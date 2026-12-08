// Copyright 2026 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tree

import (
	"os"
	"sort"
	"testing"

	"upspin.io/bind"
	"upspin.io/config"
	"upspin.io/errors"
	"upspin.io/factotum"
	"upspin.io/pack"
	"upspin.io/path"
	"upspin.io/test/testutil"
	"upspin.io/upspin"
)

// rotatedServerFactotum returns the server's factotum after a rotation from
// the test key (key/testdata/test) to pqjoe's post-quantum key, with the
// test key in its archive.
func rotatedServerFactotum(t *testing.T) upspin.Factotum {
	t.Helper()
	read := func(dir, name string) []byte {
		b, err := os.ReadFile(testutil.Repo("key", "testdata", dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	archive := append([]byte("# EE \n"), read("test", "public.upspinkey")...)
	archive = append(archive, read("test", "secret.upspinkey")...)
	f, err := factotum.NewFromKeys(read("pqjoe", "public.upspinkey"), read("pqjoe", "secret.upspinkey"), archive)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// publishKeys sets key as the public key of the server and of the tree's
// owner on the in-process key server, as the operator does after rotating
// them, and restores the old keys when the test ends.
func publishKeys(t *testing.T, cfg upspin.Config, key upspin.PublicKey) {
	t.Helper()
	ks, err := bind.KeyServer(cfg, cfg.KeyEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []upspin.UserName{serverName, userName} {
		u, err := ks.Lookup(name)
		if err != nil {
			t.Fatal(err)
		}
		old := *u
		u.PublicKey = key
		if err := ks.Put(u); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ks.Put(&old) })
	}
}

// walk lists every name under the root of tr, with directories marked by a
// trailing slash, sorted. It also checks, if packing is not
// UnassignedPack, that every directory entry has that packing.
func walk(t *testing.T, tr *Tree, packing ...upspin.Packing) ([]string, error) {
	t.Helper()
	var names []string
	var visit func(dir upspin.PathName) error
	visit = func(dir upspin.PathName) error {
		p, err := path.Parse(dir)
		if err != nil {
			return err
		}
		entries, _, err := tr.List(p)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.IsDir() {
				if len(packing) > 0 && e.Packing != packing[0] {
					t.Errorf("%s: packing %s, want %s", e.Name, e.Packing, packing[0])
				}
				names = append(names, string(e.Name)+"/")
				if err := visit(e.Name); err != nil {
					return err
				}
				continue
			}
			names = append(names, string(e.Name))
		}
		return nil
	}
	if err := visit(userName + "/"); err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

// TestRepack rotates the server's key, then repacks a tree written with the
// old key: before the repack, the new key alone cannot read the tree; after
// it, the new key reads every directory and the old key reads none. The
// repack keeps ee packing or moves to eepq.
func TestRepack(t *testing.T) {
	pack.SetEnabled(upspin.EEPQPack, true)
	t.Cleanup(func() { pack.SetEnabled(upspin.EEPQPack, false) })

	for _, packing := range []upspin.Packing{upspin.EEPack, upspin.EEPQPack} {
		t.Run(packing.String(), func(t *testing.T) {
			oldCfg, user := newConfigForTesting(t, userName)
			tr, err := New(oldCfg, user)
			if err != nil {
				t.Fatal(err)
			}
			buildTree(t, tr, oldCfg)
			want, err := walk(t, tr)
			if err != nil {
				t.Fatal(err)
			}

			rotated := rotatedServerFactotum(t)
			newCfg := config.SetPacking(config.SetFactotum(oldCfg, rotated), packing)
			publishKeys(t, oldCfg, rotated.PublicKey())

			// The new key alone does not read what the old one signed,
			// although the old key is in its archive.
			tr, err = New(newCfg, user)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := walk(t, tr); err == nil {
				t.Fatal("the rotated key read the tree before the repack")
			}

			// Repack: read with the old key, write with the new one.
			readCfg := config.SetFactotum(oldCfg, rotated.Pop())
			if readCfg.Factotum().PublicKey() != oldCfg.Factotum().PublicKey() {
				t.Fatal("Pop does not give the old key")
			}
			tr, err = New(readCfg, user)
			if err != nil {
				t.Fatal(err)
			}
			dirs, err := tr.Repack(newCfg)
			if err != nil {
				t.Fatalf("Repack: %v", err)
			}
			wantDirs := 0
			for _, name := range want {
				if name[len(name)-1] == '/' {
					wantDirs++
				}
			}
			if wantDirs++; dirs != wantDirs { // + the root
				t.Errorf("Repack rewrote %d directories, want %d", dirs, wantDirs)
			}

			// The new key reads everything, packed as asked.
			tr, err = New(newCfg, user)
			if err != nil {
				t.Fatal(err)
			}
			got, err := walk(t, tr, packing)
			if err != nil {
				t.Fatalf("after the repack: %v", err)
			}
			if len(got) != len(want) {
				t.Fatalf("after the repack: got %q, want %q", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("after the repack: got %q, want %q", got, want)
				}
			}
			root, err := user.Root()
			if err != nil {
				t.Fatal(err)
			}
			if root.Packing != packing {
				t.Errorf("root packing is %s, want %s", root.Packing, packing)
			}

			// The old key no longer reads it.
			tr, err = New(oldCfg, user)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := walk(t, tr); err == nil {
				t.Error("the old key read the tree after the repack")
			}
		})
	}
}

// TestRepackMixedPacking checks that Repack rewrites a tree whose blocks
// are packed both ways, as a server running with a new -dir_packing leaves
// it: the root and the paths it changed in eepq, the rest in ee. After the
// repack, every directory is eepq.
func TestRepackMixedPacking(t *testing.T) {
	pack.SetEnabled(upspin.EEPQPack, true)
	t.Cleanup(func() { pack.SetEnabled(upspin.EEPQPack, false) })

	baseCfg, user := newConfigForTesting(t, userName)
	pq := rotatedServerFactotum(t)
	publishKeys(t, baseCfg, pq.PublicKey())
	eeCfg := config.SetFactotum(baseCfg, pq)
	eepqCfg := config.SetPacking(eeCfg, upspin.EEPQPack)

	tr, err := New(eeCfg, user)
	if err != nil {
		t.Fatal(err)
	}
	buildTree(t, tr, eeCfg)
	want, err := walk(t, tr)
	if err != nil {
		t.Fatal(err)
	}

	// The server now packs with eepq, and changes one path.
	tr, err = New(eepqCfg, user)
	if err != nil {
		t.Fatal(err)
	}
	// Load the root first: put increments the sequence before it loads
	// the root, and this test reuses one log, whose saved root would
	// then keep its old sequence and not be written again.
	if _, _, err := tr.List(mkpath(t, userName+"/")); err != nil {
		t.Fatal(err)
	}
	p, de := newDirEntry("/orig/sub2/new", isDir, eepqCfg)
	if _, err := tr.Put(p, de); err != nil {
		t.Fatal(err)
	}
	if err := tr.Flush(); err != nil {
		t.Fatal(err)
	}
	want = append(want, userName+"/orig/sub2/new/")
	sort.Strings(want)
	mixed := 0
	entries, _, err := tr.List(mkpath(t, userName+"/orig"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() && e.Packing == upspin.EEPack {
			mixed++
		}
	}
	if mixed == 0 {
		t.Fatal("the tree is not mixed: no ee directory left under /orig")
	}

	tr, err = New(eepqCfg, user)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Repack(eepqCfg); err != nil {
		t.Fatalf("Repack: %v", err)
	}
	tr, err = New(eepqCfg, user)
	if err != nil {
		t.Fatal(err)
	}
	got, err := walk(t, tr, upspin.EEPQPack)
	if err != nil {
		t.Fatalf("after the repack: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("after the repack: got %q, want %q", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("after the repack: got %q, want %q", got, want)
		}
	}
}

// TestRepackChecksConfig checks that Repack refuses a config for another
// server user, or with a packing that is not registered.
func TestRepackChecksConfig(t *testing.T) {
	cfg, user := newConfigForTesting(t, userName)
	tr, err := New(cfg, user)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Repack(config.SetUserName(cfg, "other@server.com")); !errors.Is(errors.Invalid, err) {
		t.Errorf("Repack for another server user: got %v, want Invalid", err)
	}
	if _, err := tr.Repack(config.SetPacking(cfg, upspin.Packing(200))); !errors.Is(errors.Invalid, err) {
		t.Errorf("Repack with an unregistered packing: got %v, want Invalid", err)
	}
	pack.SetEnabled(upspin.EEPQPack, false)
	if _, err := tr.Repack(config.SetPacking(cfg, upspin.EEPQPack)); !errors.Is(errors.Invalid, err) {
		t.Errorf("Repack with a disabled packing: got %v, want Invalid", err)
	}
	// A tree with no root is left alone.
	if dirs, err := tr.Repack(cfg); err != nil || dirs != 0 {
		t.Errorf("Repack of a tree with no root: %d, %v; want 0, nil", dirs, err)
	}
}
