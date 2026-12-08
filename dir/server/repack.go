// Copyright 2026 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"strings"

	"upspin.io/client/clientutil"
	"upspin.io/cloud/storage"
	"upspin.io/dir/server/serverlog"
	"upspin.io/dir/server/tree"
	"upspin.io/errors"
	"upspin.io/log"
	"upspin.io/upspin"
)

// RepackTrees rewrites every user tree in the server's log directory with
// cfg: its factotum's current key and its packing (issue 155). It is run
// once, on the operator's request, after a rotation of the server's key,
// before the server serves directories again.
//
// readCfg reads the trees as they are: its factotum must have the key the
// blocks were written with as its current key, normally cfg's factotum
// after Pop. This is the one place where the server trusts its old key.
//
// options are those of New: logDir=, backend= and the backend's options.
// A tree that cfg already reads (repacked by an earlier run) is skipped,
// so an interrupted run can be repeated. It returns, for each user, the
// number of directories rewritten, and the first error, after trying every
// tree.
func RepackTrees(readCfg, cfg upspin.Config, options ...string) (map[upspin.UserName]int, error) {
	const op errors.Op = "dir/server.RepackTrees"
	if readCfg == nil || cfg == nil || readCfg.Factotum() == nil || cfg.Factotum() == nil {
		return nil, errors.E(op, errors.Invalid, "nil config or factotum")
	}
	if readCfg.Factotum().PublicKey() == cfg.Factotum().PublicKey() {
		return nil, errors.E(op, errors.Invalid, "the read and write keys are the same: is the old key in secret2.upspinkey?")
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

	users, err := serverlog.ListUsers(logDir)
	if err != nil {
		return nil, errors.E(op, err)
	}
	done := make(map[upspin.UserName]int)
	var firstErr error
	for _, name := range users {
		dirs, err := repackTree(readCfg, cfg, name, logDir, store)
		if err != nil {
			log.Error.Printf("%s: %s: %v", op, name, err)
			if firstErr == nil {
				firstErr = errors.E(op, name, err)
			}
			continue
		}
		done[name] = dirs
		log.Info.Printf("%s: %s: %d directories rewritten", op, name, dirs)
	}
	return done, firstErr
}

// repackTree repacks the tree of one user. It returns 0 for a tree with no
// root, or one that cfg already reads.
func repackTree(readCfg, cfg upspin.Config, name upspin.UserName, logDir string, store storage.Storage) (int, error) {
	// The root's backup in storage is named after the server's current
	// key, so open the log with the new one: the next backup goes under
	// the new name.
	user, err := serverlog.Open(name, logDir, cfg.Factotum(), store)
	if err != nil {
		return 0, err
	}
	defer user.Close()
	root, err := user.Root()
	if errors.Is(errors.NotExist, err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	if _, err := clientutil.ReadAll(cfg, root); err == nil {
		log.Info.Printf("dir/server.RepackTrees: %s: the root already reads with the new key; skipped", name)
		return 0, nil
	}
	t, err := tree.New(readCfg, user)
	if err != nil {
		return 0, err
	}
	return t.Repack(cfg)
}
