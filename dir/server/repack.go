// Copyright 2026 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"sort"
	"strings"

	"upspin.io/client/clientutil"
	"upspin.io/cloud/storage"
	"upspin.io/config"
	"upspin.io/dir/server/serverlog"
	"upspin.io/dir/server/tree"
	"upspin.io/errors"
	"upspin.io/log"
	"upspin.io/upspin"
)

// RepackResult reports what RepackTrees did with each user tree.
type RepackResult struct {
	// Rewritten holds the number of directories rewritten, per tree.
	Rewritten map[upspin.UserName]int
	// Skipped lists the trees with no root, or already signed with the
	// current key and packed with cfg's packing.
	Skipped []upspin.UserName
	// Failed holds the error, per tree that could not be repacked.
	Failed map[upspin.UserName]error
}

// RepackTrees rewrites every user tree in the server's log directory with
// cfg: its factotum's current key, and its packing (issue 155). It is run
// once, on the operator's request, after a rotation of the server's key or
// to change the packing of directory blocks, before the server serves
// directories again.
//
// A tree is read with the previous key from the factotum's archive
// (cfg.Factotum().Pop()), verifying every block once; or, if it is signed
// with the current key already, with that. This is the one place where the server
// trusts its old key. Requests to the store authenticate with the current
// key, so the key server must have it already.
//
// options are those of New: logDir=, backend= and the backend's options.
// A tree that is done already is skipped, so an interrupted run can be
// repeated. Every tree is tried; the error reports how many failed.
func RepackTrees(cfg upspin.Config, options ...string) (*RepackResult, error) {
	const op errors.Op = "dir/server.RepackTrees"
	if cfg == nil || cfg.Factotum() == nil {
		return nil, errors.E(op, errors.Invalid, "nil config or factotum")
	}
	var (
		logDir      string
		backend     string
		storageOpts []storage.DialOpts
	)
	for _, opt := range options {
		switch {
		case strings.HasPrefix(opt, "logDir="):
			logDir = strings.TrimPrefix(opt, "logDir=")
		case strings.HasPrefix(opt, "backend="):
			backend = strings.TrimPrefix(opt, "backend=")
		default:
			storageOpts = append(storageOpts, storage.WithOptions(opt))
		}
	}
	if logDir == "" {
		return nil, errors.E(op, errors.Invalid, "no logDir")
	}
	var store storage.Storage
	if backend != "" {
		var err error
		store, err = storage.Dial(backend, storageOpts...)
		if err != nil {
			return nil, errors.E(op, err)
		}
	}
	readCfg := config.SetFactotum(cfg, readFactotum{
		Factotum: cfg.Factotum().Pop(),
		signer:   cfg.Factotum(),
	})

	users, err := serverlog.ListUsers(logDir)
	if err != nil {
		return nil, errors.E(op, err)
	}
	sort.Slice(users, func(i, j int) bool { return users[i] < users[j] })
	res := &RepackResult{
		Rewritten: make(map[upspin.UserName]int),
		Failed:    make(map[upspin.UserName]error),
	}
	for _, name := range users {
		dirs, skipped, err := repackTree(readCfg, cfg, name, logDir, store)
		switch {
		case err != nil:
			log.Error.Printf("%s: %s: %v", op, name, err)
			res.Failed[name] = err
		case skipped:
			res.Skipped = append(res.Skipped, name)
		default:
			res.Rewritten[name] = dirs
			log.Info.Printf("%s: %s: %d directories rewritten", op, name, dirs)
		}
	}
	if len(res.Failed) > 0 {
		return res, errors.E(op, errors.Errorf("%d of %d trees failed", len(res.Failed), len(users)))
	}
	return res, nil
}

// readFactotum reads with one key, the old one, and signs requests to
// servers with another, the current one: the store checks that signature
// against the key server, which has only the current key. Nothing is
// packed with it, so FileSign is never used.
type readFactotum struct {
	upspin.Factotum // the old key
	signer          upspin.Factotum
}

// Sign implements upspin.Factotum.
func (f readFactotum) Sign(hash []byte) (upspin.Signature, error) {
	return f.signer.Sign(hash)
}

// repackTree repacks the tree of one user. It reports skipped for a tree
// with no root, or whose root cfg already reads and is packed with cfg's
// packing.
func repackTree(readCfg, cfg upspin.Config, name upspin.UserName, logDir string, store storage.Storage) (dirs int, skipped bool, err error) {
	// The root's backup in storage is named after the server's current
	// key, so open the log with it: backups go under the new name.
	user, err := serverlog.Open(name, logDir, cfg.Factotum(), store)
	if err != nil {
		return 0, false, err
	}
	defer user.Close()
	root, err := user.Root()
	if errors.Is(errors.NotExist, err) {
		return 0, true, nil
	} else if err != nil {
		return 0, false, err
	}
	// A tree already signed with the current key is read with it: it
	// needs only a new packing, or nothing.
	if _, err := clientutil.ReadAll(cfg, root); err == nil {
		if root.Packing == cfg.Packing() {
			return 0, true, nil
		}
		readCfg = cfg
	}
	t, err := tree.New(readCfg, user)
	if err != nil {
		return 0, false, err
	}
	dirs, err = t.Repack(cfg)
	return dirs, false, err
}
