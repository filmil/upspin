// Copyright 2016 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package upspinserver is a combined DirServer and StoreServer for use on
// stand-alone machines. It provides only the production implementations of the
// dir and store servers (dir/server and store/server).
// It provides the common cod used by all upspinserver commands.
package upspinserver // import "upspin.io/serverutil/upspinserver"

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"upspin.io/bind"
	"upspin.io/client"
	"upspin.io/config"
	dirServer "upspin.io/dir/server"
	"upspin.io/errors"
	"upspin.io/factotum"
	"upspin.io/flags"
	"upspin.io/log"
	"upspin.io/pack"
	"upspin.io/rpc/dirserver"
	"upspin.io/rpc/storeserver"
	"upspin.io/serverutil/metrics"
	"upspin.io/serverutil/perm"
	"upspin.io/serverutil/web"
	storeServer "upspin.io/store/server"
	"upspin.io/subcmd"
	"upspin.io/upspin"
	"upspin.io/version"

	// Packers.
	_ "upspin.io/pack/ee"
	_ "upspin.io/pack/eeintegrity"
	_ "upspin.io/pack/plain"

	// Required transports.
	_ "upspin.io/transports"
)

var (
	cfgPath   = flag.String("serverconfig", defaultCfgPath(), "server configuration `directory`")
	enableWeb = flag.Bool("web", false, "enable Upspin web interface")
	// See issue 155: a rotation of the server's key.
	repackDirTrees = flag.Bool("repack_dir_trees", false, "serve only the store, and rewrite every directory tree with the server's current key and -dir_packing, reading it with the previous key from secret2.upspinkey (or the current one, if none); the key server must have the current key. Run once after a rotation of the server's key, then restart without it. Old blocks stay in the store")
	dirPacking     = flag.String("dir_packing", "ee", "`packing` of directory blocks: ee, or eepq, which needs -eepq and post-quantum keys for the server and every tree's owner")
	readyCh        = make(chan struct{})
)

func defaultCfgPath() string {
	home, err := config.Homedir()
	if err != nil {
		home = "/"
	}
	return filepath.Join(home, "upspin", "server")
}

func Main() (ready chan struct{}) {
	flags.Parse(flags.Server, "metrics_addr")
	metrics.ServeFromFlags()

	if git := version.GitSHA; git != "" {
		log.Info.Printf("upspinserver built on %s at commit %s",
			version.BuildTime.In(time.UTC).Format(time.Stamp+" UTC"),
			git)
	}
	_, cfg, perm, err := initServer(startup)
	if err == noConfig {
		log.Info.Print("Configuration file not found. Running in setup mode.")
		http.Handle("/", &setupHandler{})
	} else if err != nil {
		log.Fatal(err)
	} else if *enableWeb && perm != nil {
		http.Handle("/", web.New(cfg, perm))
	}

	return readyCh
}

var noConfig = errors.Str("no configuration")

type initMode int

const (
	startup initMode = iota
	setupServer
)

func initServer(mode initMode) (*subcmd.ServerConfig, upspin.Config, *perm.Perm, error) {
	serverConfig, err := readServerConfig()
	if os.IsNotExist(err) {
		return nil, nil, nil, noConfig
	} else if err != nil {
		return nil, nil, nil, err
	}

	cfg := config.New()
	cfg = config.SetUserName(cfg, serverConfig.User)

	f, err := factotum.NewFromDir(*cfgPath)
	if err != nil {
		return nil, nil, nil, err
	}
	cfg = config.SetFactotum(cfg, f)

	ep := upspin.Endpoint{
		Transport: upspin.Remote,
		NetAddr:   serverConfig.Addr,
	}
	cfg = config.SetDirEndpoint(cfg, ep)
	cfg = config.SetStoreEndpoint(cfg, ep)

	if serverConfig.KeyServer != "" {
		cfg = config.SetKeyEndpoint(cfg, upspin.Endpoint{
			Transport: upspin.Remote,
			NetAddr:   serverConfig.KeyServer,
		})
	}

	storeCfg := config.SetPacking(cfg, upspin.EEIntegrityPack)
	var dirPack upspin.Packing
	switch *dirPacking {
	case "ee":
		dirPack = upspin.EEPack
	case "eepq":
		if !pack.Enabled(upspin.EEPQPack) {
			return nil, nil, nil, errors.Str("-dir_packing=eepq needs the -eepq flag")
		}
		if _, err := factotum.KEMOf(f.PublicKey()); err != nil {
			return nil, nil, nil, errors.Errorf("-dir_packing=eepq needs a post-quantum server key: %v", err)
		}
		dirPack = upspin.EEPQPack
	default:
		return nil, nil, nil, errors.Errorf("-dir_packing=%q: want ee or eepq", *dirPacking)
	}
	dirCfg := config.SetPacking(cfg, dirPack)

	// Set up StoreServer.
	var storeServerConfig []string
	switch {
	case len(serverConfig.StoreConfig) > 0:
		// Use the provided configuration, if available.
		storeServerConfig = serverConfig.StoreConfig
	default:
		// No bucket configured, use simple on-disk store.
		storagePath := filepath.Join(*cfgPath, "storage")
		storeServerConfig = []string{"backend=Disk", "basePath=" + storagePath}
	}
	store, err := storeServer.New(storeServerConfig...)
	if err != nil {
		return nil, nil, nil, err
	}

	// Route the server's own store endpoint in process so the directory
	// server, permission watcher, and repack do not traverse the public
	// address or any proxy in front of it (#141).
	if err := bind.RegisterStoreServerForEndpoint(ep, &endpointStore{StoreServer: store, ep: ep}); err != nil {
		return nil, nil, nil, err
	}

	// Set up DirServer.
	logDir := filepath.Join(*cfgPath, "dirserver-logs")
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return nil, nil, nil, err
	}
	dirServerConfig := append([]string{"logDir=" + logDir}, storeServerConfig...)

	if *repackDirTrees {
		if err := startRepack(serverConfig, f, storeCfg, dirCfg, store, dirServerConfig); err != nil {
			return nil, nil, nil, err
		}
		return serverConfig, cfg, nil, nil
	}

	dir, err := dirServer.New(dirCfg, dirServerConfig...)
	if err != nil {
		return nil, nil, nil, err
	}

	// Wrap store and dir with permission checking.
	perm := perm.NewWithDir(dirCfg, readyCh, serverConfig.User, dir)
	store = perm.WrapStore(store)
	dir = perm.WrapDir(dir)

	// Set up RPC server.
	httpStore := storeserver.New(storeCfg, store, serverConfig.Addr)
	httpDir := dirserver.New(dirCfg, dir, serverConfig.Addr)
	http.Handle("/api/Store/", httpStore)
	http.Handle("/api/Dir/", httpDir)

	// Set public-facing network address (used by Let's Encrypt).
	flags.NetAddr = string(serverConfig.Addr)

	log.Println("Store and Directory servers initialized.")
	log.Printf("Store server configuration: %s", fmtStoreConfig(storeServerConfig))

	if mode == setupServer {
		// Create Writers file if this was triggered by 'upspin setupserver'.
		go func() {
			if err := setupWriters(storeCfg); err != nil {
				log.Printf("Error creating Writers file: %v", err)
			}
		}()
	}
	return serverConfig, cfg, perm, nil
}

// startRepack serves only the store, to the server user alone, and once the
// listener is up rewrites every directory tree with dirCfg, reading it with
// the server's previous key, if any (issue 155). The directory server is
// not served meanwhile. The key server must already have the current key:
// requests to the store authenticate with it. The server keeps serving the
// store afterwards, so that it is not restarted in a loop; the operator
// restarts it without -repack_dir_trees.
func startRepack(serverConfig *subcmd.ServerConfig, f upspin.Factotum, storeCfg, dirCfg upspin.Config, store upspin.StoreServer, dirServerConfig []string) error {
	if f.Pop().PublicKey() == f.PublicKey() {
		log.Printf("-repack_dir_trees: no previous key in secret2.upspinkey; reading with the current key, to change the packing only")
	}
	guarded := &serverOnlyStore{StoreServer: store, server: serverConfig.User}
	http.Handle("/api/Store/", storeserver.New(storeCfg, guarded, serverConfig.Addr))
	flags.NetAddr = string(serverConfig.Addr)
	log.Printf("-repack_dir_trees: serving only the store, to %s; the directory server is off", serverConfig.User)

	go func() {
		<-readyCh
		log.Printf("-repack_dir_trees: rewriting every directory tree with packing %s", dirCfg.Packing())
		res, err := dirServer.RepackTrees(dirCfg, dirServerConfig...)
		if res == nil {
			log.Error.Printf("-repack_dir_trees: FAILED: %v", err)
			return
		}
		dirs := 0
		for _, n := range res.Rewritten {
			dirs += n
		}
		summary := fmt.Sprintf("%d trees rewritten (%d directories), %d skipped, %d failed",
			len(res.Rewritten), dirs, len(res.Skipped), len(res.Failed))
		if err != nil {
			for name, err := range res.Failed {
				log.Error.Printf("-repack_dir_trees: %s: %v", name, err)
			}
			log.Error.Printf("-repack_dir_trees: FAILED: %s. Fix the cause and run again: a run rewrites every tree, so repeating it is safe.", summary)
			return
		}
		log.Printf("-repack_dir_trees: DONE: %s. Restart without -repack_dir_trees.", summary)
	}()
	return nil
}

// endpointStore wraps an in-process StoreServer so that Endpoint() reports the
// server's public remote endpoint (which is stored in DirEntry block locations)
// while Get, Put, and Delete run in process without going through the network
// or any front-end proxy (#141).
type endpointStore struct {
	upspin.StoreServer
	ep upspin.Endpoint
}

func (s *endpointStore) Endpoint() upspin.Endpoint {
	return s.ep
}

func (s *endpointStore) Dial(cfg upspin.Config, e upspin.Endpoint) (upspin.Service, error) {
	svc, err := s.StoreServer.Dial(cfg, e)
	if err != nil {
		return nil, err
	}
	return &endpointStore{StoreServer: svc.(upspin.StoreServer), ep: s.ep}, nil
}

// serverOnlyStore lets only the server user use the store, while
// -repack_dir_trees runs and the Writers file cannot be read.
type serverOnlyStore struct {
	upspin.StoreServer
	server, user upspin.UserName
}

func (s *serverOnlyStore) Dial(cfg upspin.Config, e upspin.Endpoint) (upspin.Service, error) {
	svc, err := s.StoreServer.Dial(cfg, e)
	if err != nil {
		return nil, err
	}
	return &serverOnlyStore{StoreServer: svc.(upspin.StoreServer), server: s.server, user: cfg.UserName()}, nil
}

func (s *serverOnlyStore) check(op errors.Op) error {
	if s.user != s.server {
		return errors.E(op, s.user, errors.Permission, "only the server user, while -repack_dir_trees runs")
	}
	return nil
}

func (s *serverOnlyStore) Get(ref upspin.Reference) ([]byte, *upspin.Refdata, []upspin.Location, error) {
	if err := s.check("upspinserver.serverOnlyStore.Get"); err != nil {
		return nil, nil, nil, err
	}
	return s.StoreServer.Get(ref)
}

func (s *serverOnlyStore) Put(data []byte) (*upspin.Refdata, error) {
	if err := s.check("upspinserver.serverOnlyStore.Put"); err != nil {
		return nil, err
	}
	return s.StoreServer.Put(data)
}

func (s *serverOnlyStore) Delete(ref upspin.Reference) error {
	if err := s.check("upspinserver.serverOnlyStore.Delete"); err != nil {
		return err
	}
	return s.StoreServer.Delete(ref)
}

// fmtStoreConfig formats a ServerConfig.StoreConfig value as a string,
// omitting any fields that may include sensitive information.
func fmtStoreConfig(cfg []string) string {
	var out []string
	for _, s := range cfg {
		if !containsAny(s, "appkey", "token", "private") {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

func containsAny(s string, lowerCaseNeedles ...string) bool {
	ls := strings.ToLower(s)
	for _, n := range lowerCaseNeedles {
		if strings.Contains(ls, n) {
			return true
		}
	}
	return false
}

type setupHandler struct {
	mu   sync.Mutex
	done bool
	web  http.Handler
}

func (h *setupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	if h.done {
		web := h.web
		h.mu.Unlock()
		if web != nil {
			web.ServeHTTP(w, r)
		} else {
			http.NotFound(w, r)
		}
		return
	}
	defer h.mu.Unlock()

	switch r.URL.Path {
	case "/":
		fmt.Fprint(w, "Unconfigured Upspin Server")
		return
	case "/setupserver":
		if r.Method != "POST" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// The rest of this function is the setupserver handler.
	default:
		http.NotFound(w, r)
		return
	}

	files := map[string][]byte{}
	if err := json.NewDecoder(r.Body).Decode(&files); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if err := os.MkdirAll(*cfgPath, 0700); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	for _, name := range subcmd.SetupServerFiles {
		body, ok := files[name]
		if !ok {
			http.Error(w, fmt.Sprintf("missing config file %q", name), http.StatusBadRequest)
			return
		}
		err := os.WriteFile(filepath.Join(*cfgPath, name), body, 0600)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			os.RemoveAll(*cfgPath)
			return
		}
	}
	_, cfg, perm, err := initServer(setupServer)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "OK")

	h.done = true
	if *enableWeb {
		h.web = web.New(cfg, perm)
	}
}

func setupWriters(cfg upspin.Config) error {
	writers, err := os.ReadFile(filepath.Join(*cfgPath, "Writers"))
	if err != nil {
		return err
	}

	c := client.New(cfg)

	dir := upspin.PathName(cfg.UserName())
	if err := existsOK(c.MakeDirectory(dir)); err != nil {
		return err
	}

	dir += "/Group"
	if err := existsOK(c.MakeDirectory(dir)); err != nil {
		return err
	}

	file := dir + "/Writers"
	_, err = c.Put(file, writers)
	return err
}

// existsOK returns err if it is not an errors.Exist error,
// in which case it returns nil.
func existsOK(_ *upspin.DirEntry, err error) error {
	if errors.Is(errors.Exist, err) {
		return nil
	}
	return err
}

func readServerConfig() (*subcmd.ServerConfig, error) {
	cfgFile := filepath.Join(*cfgPath, subcmd.ServerConfigFile)
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		// We can't return the usual errors.E because the caller wants
		// to match on the raw error.  But give the admin a clue.
		log.Printf("unable to read configuration: %s", err)
		return nil, err
	}
	cfg := &subcmd.ServerConfig{}
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}
