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
// It is for a rotation of the directory server's key (issue 155). The tree
// must have been opened with a config whose factotum has the key the
// blocks were written with as its current key (for example, after a
// rotation, the server's factotum after Pop), so that Repack can read and
// verify every block before rewriting it. This is the one place where the
// old key is trusted, once, on the operator's explicit request; a tree
// opened with the new key never verifies a block signed with the old one.
//
// After Repack, the tree uses cfg for everything, and its blocks verify
// with cfg's key only. A tree with no root is left as it is.
func (t *Tree) Repack(cfg upspin.Config) (dirs int, err error) {
	const op errors.Op = "dir/server/tree.Repack"
	if cfg == nil || cfg.Factotum() == nil {
		return 0, errors.E(op, errors.Invalid, "nil config or factotum")
	}
	if cfg.UserName() != t.config.UserName() {
		return 0, errors.E(op, errors.Invalid, errors.Errorf("config is for %s, the tree's server is %s", cfg.UserName(), t.config.UserName()))
	}
	packer := pack.Lookup(cfg.Packing())
	if packer == nil {
		return 0, errors.E(op, errors.Invalid, errors.Errorf("no packing %s registered", cfg.Packing()))
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.loadRoot(); errors.Is(errors.NotExist, err) {
		return 0, nil
	} else if err != nil {
		return 0, errors.E(op, err)
	}
	// Write out what the log recovered, still with the old key, so that
	// no node is dirty while the whole tree is read.
	if err := t.flush(); err != nil {
		return 0, errors.E(op, err)
	}

	// Read every directory with the old key, verifying each block.
	type dir struct {
		n     *node
		level int
	}
	var all []dir
	maxLevel := 0
	err = t.traverse(t.root, 0, func(n *node, level int) error {
		if n.entry.IsDir() {
			all = append(all, dir{n, level})
			if level > maxLevel {
				maxLevel = level
			}
		}
		return nil
	})
	if err != nil {
		return 0, errors.E(op, err)
	}

	// Rewrite all of them with the new key, deepest first (flush).
	t.config = cfg
	t.packer = packer
	if len(t.dirtyNodes) < maxLevel+1 {
		dirty := make([]map[*node]struct{}, maxLevel+1)
		copy(dirty, t.dirtyNodes)
		t.dirtyNodes = dirty
	}
	// A new sequence number: the user's log saves a root only when its
	// sequence changes, and every rewritten entry is a change to watchers.
	t.sequence++
	for _, d := range all {
		t.setNodeDirtyAt(d.level, d.n)
	}
	if err := t.flush(); err != nil {
		return 0, errors.E(op, err)
	}
	return len(all), nil
}
