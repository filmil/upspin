// Copyright 2026 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package upspinserver

import (
	"testing"

	"upspin.io/config"
	"upspin.io/errors"
	"upspin.io/upspin"
)

// fakeStore is a StoreServer that counts the calls that reach it.
type fakeStore struct {
	upspin.StoreServer
	calls int
}

func (s *fakeStore) Dial(upspin.Config, upspin.Endpoint) (upspin.Service, error) { return s, nil }
func (s *fakeStore) Get(upspin.Reference) ([]byte, *upspin.Refdata, []upspin.Location, error) {
	s.calls++
	return nil, nil, nil, nil
}
func (s *fakeStore) Put([]byte) (*upspin.Refdata, error) { s.calls++; return nil, nil }
func (s *fakeStore) Delete(upspin.Reference) error       { s.calls++; return nil }

// TestServerOnlyStore checks that while -repack_dir_trees runs, only the
// server user reaches the store.
func TestServerOnlyStore(t *testing.T) {
	const server upspin.UserName = "server@example.com"
	inner := &fakeStore{}
	guarded := &serverOnlyStore{StoreServer: inner, server: server}
	dial := func(u upspin.UserName) upspin.StoreServer {
		t.Helper()
		svc, err := guarded.Dial(config.SetUserName(config.New(), u), upspin.Endpoint{})
		if err != nil {
			t.Fatal(err)
		}
		return svc.(upspin.StoreServer)
	}

	for _, u := range []upspin.UserName{"other@example.com", ""} {
		s := dial(u)
		if _, _, _, err := s.Get("ref"); !errors.Is(errors.Permission, err) {
			t.Errorf("Get by %q: got %v, want Permission", u, err)
		}
		if _, err := s.Put([]byte("data")); !errors.Is(errors.Permission, err) {
			t.Errorf("Put by %q: got %v, want Permission", u, err)
		}
		if err := s.Delete("ref"); !errors.Is(errors.Permission, err) {
			t.Errorf("Delete by %q: got %v, want Permission", u, err)
		}
	}
	if inner.calls != 0 {
		t.Fatalf("%d calls by other users reached the store", inner.calls)
	}

	s := dial(server)
	if _, _, _, err := s.Get("ref"); err != nil {
		t.Errorf("Get by the server: %v", err)
	}
	if _, err := s.Put([]byte("data")); err != nil {
		t.Errorf("Put by the server: %v", err)
	}
	if err := s.Delete("ref"); err != nil {
		t.Errorf("Delete by the server: %v", err)
	}
	if inner.calls != 3 {
		t.Errorf("%d calls by the server reached the store, want 3", inner.calls)
	}
}
