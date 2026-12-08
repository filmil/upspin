// Copyright 2026 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tree // import "upspin.io/dir/server/tree"

import (
	"upspin.io/errors"
	"upspin.io/pack"
	"upspin.io/upspin"
)

// Repack rewrites every directory block of the tree, packed and signed
// with cfg: its factotum's current key, and its packing. It returns the
// number of directories rewritten.
//
// It is for a rotation of the directory server's key, or a change of the
// packing of directory blocks (issue 155). The tree must have been opened
// with a config that reads its blocks as they are: after a rotation, one
// whose factotum has the key the blocks were written with as its current
// key. Repack reads and verifies every block with it, once, and writes
// nothing with it; this is the one place where an old key is trusted, on
// the operator's explicit request. Entries the log recovered when the tree
// was opened are written with cfg too.
//
// Every directory is held in memory until all are written, and the old
// blocks stay in the store, unreferenced.
//
// After Repack, the tree uses cfg for everything. On an error the tree is
// left half changed and must not be used further. A tree with no root is
// left as it is.
func (t *Tree) Repack(cfg upspin.Config) (dirs int, err error) {
	const op errors.Op = "dir/server/tree.Repack"
	if cfg == nil || cfg.Factotum() == nil {
		return 0, errors.E(op, errors.Invalid, "nil config or factotum")
	}
	packer := pack.Lookup(cfg.Packing())
	if packer == nil || !pack.Enabled(cfg.Packing()) {
		return 0, errors.E(op, errors.Invalid, errors.Errorf("packing %s is not registered or not enabled", cfg.Packing()))
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if cfg.UserName() != t.config.UserName() {
		return 0, errors.E(op, errors.Invalid, errors.Errorf("config is for %s, the tree's server is %s", cfg.UserName(), t.config.UserName()))
	}
	if err := t.loadRoot(); errors.Is(errors.NotExist, err) {
		return 0, nil
	} else if err != nil {
		return 0, errors.E(op, err)
	}

	// Read every directory with the tree's config, verifying each block.
	// A dirty node, recovered from the log, is already in memory.
	type dir struct {
		n     *node
		level int
	}
	var all []dir
	maxLevel := 0
	var walk func(n *node, level int) error
	walk = func(n *node, level int) error {
		if !n.entry.IsDir() {
			return nil
		}
		all = append(all, dir{n, level})
		if level > maxLevel {
			maxLevel = level
		}
		if n.kids == nil && !n.dirty && len(n.entry.Blocks) > 0 {
			if err := t.loadKids(n); err != nil {
				return err
			}
		}
		for _, kid := range n.kids {
			if err := walk(kid, level+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(t.root, 0); err != nil {
		return 0, errors.E(op, err)
	}

	// Write all of them with cfg, deepest first (flush). A new sequence
	// number, because the user's log saves a root only when its sequence
	// changes, and every rewritten entry is a change to watchers.
	t.config = cfg
	t.packer = packer
	t.sequence++
	if len(t.dirtyNodes) < maxLevel+1 {
		dirty := make([]map[*node]struct{}, maxLevel+1)
		copy(dirty, t.dirtyNodes)
		t.dirtyNodes = dirty
	}
	for _, d := range all {
		t.setNodeDirtyAt(d.level, d.n)
	}
	if err := t.flush(); err != nil {
		return 0, errors.E(op, err)
	}
	return len(all), nil
}
