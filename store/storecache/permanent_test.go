// Copyright 2026 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package storecache

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"upspin.io/bind"
	"upspin.io/config"
	"upspin.io/errors"
	"upspin.io/store/inprocess"
	"upspin.io/upspin"
)

// flakyStore is a store behind a proxy (https://github.com/filmil/upspin/issues/139):
// a Put of more than limit bytes fails as the RPC client reports a proxy's
// "413 Request Entity Too Large", and the next transient Puts fail with a
// "503 Service Temporarily Unavailable". All its connections share one state.
type flakyStore struct {
	upspin.StoreServer
	st *flakyState
}

type flakyState struct {
	mu        sync.Mutex
	limit     int  // Puts of more bytes than this are rejected with a 413.
	transient int  // this many next Puts fail with a transient error:
	timeout   bool // a timeout if set, else a 503.
}

func (s *flakyStore) Dial(cfg upspin.Config, e upspin.Endpoint) (upspin.Service, error) {
	inner, err := s.StoreServer.Dial(cfg, e)
	if err != nil {
		return nil, err
	}
	return &flakyStore{StoreServer: inner.(upspin.StoreServer), st: s.st}, nil
}

func (s *flakyStore) Put(data []byte) (*upspin.Refdata, error) {
	s.st.mu.Lock()
	limit := s.st.limit
	transient := s.st.transient > 0
	if transient {
		s.st.transient--
	}
	timeout := s.st.timeout
	s.st.mu.Unlock()
	if transient && timeout {
		return nil, errors.E(errors.Op("rpc.Invoke"), errors.IO,
			errors.Str("dial tcp: i/o timeout"))
	}
	if transient {
		return nil, errors.E(errors.Op("rpc.Invoke"), errors.IO,
			errors.Errorf("503 Service Temporarily Unavailable: <html>nginx</html>"))
	}
	if limit > 0 && len(data) > limit {
		return nil, errors.E(errors.Op("rpc.Invoke"), errors.IO,
			errors.Errorf("413 Request Entity Too Large: <html><head><title>413 Request Entity Too Large</title></head></html>"))
	}
	return s.StoreServer.Put(data)
}

const limit = 1000

var testState = &flakyState{}

func init() {
	// The bind registry is global: one store for the package's tests,
	// whose behavior each test sets through testState.
	if err := bind.RegisterStoreServer(upspin.InProcess, &flakyStore{StoreServer: inprocess.New(), st: testState}); err != nil {
		panic(err)
	}
}

func setStore(t *testing.T, limit, transient int, timeout bool) {
	set := func(limit, transient int, timeout bool) {
		testState.mu.Lock()
		testState.limit, testState.transient, testState.timeout = limit, transient, timeout
		testState.mu.Unlock()
	}
	set(limit, transient, timeout)
	// Reset directly: a cleanup that called setStore would register
	// another cleanup, and so on without end.
	t.Cleanup(func() { set(0, 0, false) })
}

// unique makes block contents that no earlier run of a test has stored, so
// that a block found in the (process-wide) store was written by this run.
func unique(t *testing.T, tag string, n int) []byte {
	head := fmt.Sprintf("%s %s %d ", t.Name(), tag, time.Now().UnixNano())
	if n < len(head) {
		n = len(head)
	}
	return []byte(head + strings.Repeat("x", n-len(head)))
}

func newTestCache(t *testing.T) (*storeCache, string, upspin.Config, upspin.Endpoint) {
	dir := t.TempDir()
	cfg := config.SetUserName(config.New(), "user@example.com")
	c, _, err := newCache(cfg, filepath.Join(dir, "storecache"), filepath.Join(dir, "storewritebackqueue"), 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	return c, dir, cfg, upspin.Endpoint{Transport: upspin.InProcess}
}

// flushAllWithin flushes every location at once, and fails the test if
// that takes longer than d: a stalled writeback queue makes flush wait for
// minutes.
func flushAllWithin(t *testing.T, c *storeCache, locs []upspin.Location, d time.Duration) {
	t.Helper()
	var wg sync.WaitGroup
	for _, loc := range locs {
		wg.Add(1)
		go func(loc upspin.Location) {
			defer wg.Done()
			c.wbq.flush(loc)
		}(loc)
	}
	done := make(chan bool)
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("flushes did not finish within %s: the writeback queue is stalled", d)
	}
}

func inStore(t *testing.T, cfg upspin.Config, e upspin.Endpoint, ref upspin.Reference) bool {
	store, err := bind.StoreServer(cfg, e)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = store.Get(ref)
	return err == nil
}

// A block the store rejects permanently is set aside, and the blocks queued
// behind it are still written back.
func TestPermanentRejectionDoesNotStall(t *testing.T) {
	setStore(t, limit, 0, false)
	c, dir, cfg, e := newTestCache(t)
	failedBefore := writebackFailed.Value()

	big := unique(t, "big", 2*limit)
	bigRef, err := c.put(cfg, big, e)
	if err != nil {
		t.Fatal(err)
	}
	// Queued behind the big block before anything is flushed.
	var small []upspin.Reference
	for i := 0; i < 5; i++ {
		ref, err := c.put(cfg, unique(t, fmt.Sprintf("small%d", i), 10), e)
		if err != nil {
			t.Fatal(err)
		}
		small = append(small, ref)
	}
	bigLoc := upspin.Location{Reference: bigRef, Endpoint: e}
	locs := []upspin.Location{bigLoc, bigLoc} // two flushers wait on it
	for _, ref := range small {
		locs = append(locs, upspin.Location{Reference: ref, Endpoint: e})
	}
	flushAllWithin(t, c, locs, 10*time.Second)

	for _, ref := range small {
		if !inStore(t, cfg, e, ref) {
			t.Errorf("small block %s was not written back", ref)
		}
	}
	if inStore(t, cfg, e, bigRef) {
		t.Errorf("the rejected block %s is in the store", bigRef)
	}

	// The rejected block is kept, unchanged and with the reason, where it
	// is not retried, and it is counted.
	rel := c.cachePath(bigRef, e)
	failed := filepath.Join(dir, failedDirName, rel)
	if kept, err := os.ReadFile(failed); err != nil {
		t.Errorf("the rejected block was not set aside: %s", err)
	} else if !bytes.Equal(kept, big) {
		t.Errorf("the block set aside differs from the one written")
	}
	if reason, err := os.ReadFile(failed + failedReasonSuffix); err != nil {
		t.Errorf("no reason recorded: %s", err)
	} else if !strings.Contains(string(reason), "413") {
		t.Errorf("the recorded reason %q does not name the 413", reason)
	}
	if _, err := os.Stat(c.absWritebackPath(rel)); !os.IsNotExist(err) {
		t.Errorf("the rejected block is still queued for writeback: %v", err)
	}
	if got := writebackFailed.Value() - failedBefore; got != 1 {
		t.Errorf("storecache-writeback-failed went up by %d, want 1", got)
	}
}

// TestFlushWaitsForBufferedRequests verifies that flushing immediately after
// queuing a batch of blocks never returns before those blocks are written back,
// even when wbq.request and wbq.flushRequest are both ready in scheduler's
// select (#154).
func TestFlushWaitsForBufferedRequests(t *testing.T) {
	setStore(t, 0, 0, false)
	c, _, cfg, e := newTestCache(t)

	for round := 0; round < 50; round++ {
		var refs []upspin.Reference
		var locs []upspin.Location
		for i := 0; i < 8; i++ {
			ref, err := c.put(cfg, unique(t, fmt.Sprintf("r%d-b%d", round, i), 16), e)
			if err != nil {
				t.Fatal(err)
			}
			refs = append(refs, ref)
			locs = append(locs, upspin.Location{Reference: ref, Endpoint: e})
		}
		if round%2 == 0 {
			flushAllWithin(t, c, locs, 10*time.Second)
		} else {
			flushAllWithin(t, c, []upspin.Location{emptyLocation}, 10*time.Second)
		}
		for _, ref := range refs {
			if !inStore(t, cfg, e, ref) {
				t.Fatalf("round %d: block %s was not written back before flush returned", round, ref)
			}
		}
	}
}

// After transient failures, the queue retries until the store accepts the
// blocks. Before the fix a failed retry scheduled no further one, and the
// queue stopped for good. A new endpoint gets one request at a time until
// one succeeds, so the failures happen in order: the first request, then
// the probe after retryInterval.
func TestTransientFailuresAreRetried(t *testing.T) {
	testRetried(t, false)
}

// The same with timeouts, which take another path in the scheduler: a timed
// out probe used to leave its endpoint dead with no retry scheduled.
func TestTimedOutProbeIsRetried(t *testing.T) {
	testRetried(t, true)
}

func testRetried(t *testing.T, timeout bool) {
	old := retryInterval
	retryInterval = 20 * time.Millisecond
	t.Cleanup(func() { retryInterval = old })
	setStore(t, 0, 2, timeout)
	c, _, cfg, e := newTestCache(t)

	var locs []upspin.Location
	var refs []upspin.Reference
	for i := 0; i < 3; i++ {
		ref, err := c.put(cfg, unique(t, fmt.Sprintf("b%d", i), 10), e)
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
		locs = append(locs, upspin.Location{Reference: ref, Endpoint: e})
	}
	flushAllWithin(t, c, locs, 10*time.Second)
	for _, ref := range refs {
		if !inStore(t, cfg, e, ref) {
			t.Errorf("block %s was not written back after the store recovered", ref)
		}
	}
}

func TestIsPermanent(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		// Too large, under each of the status's names, raw or wrapped.
		{errors.E(errors.IO, errors.Errorf("413 Request Entity Too Large: <html>")), true},
		{errors.E(errors.IO, errors.Errorf("413 Payload Too Large: x")), true},
		{errors.E(errors.Op("store/remote.Put"), errors.E(errors.IO, errors.Errorf("413 Content Too Large: x"))), true},
		{errors.Errorf("413 Request Entity Too Large"), true},
		// As eph4's log showed it (#139): a nested error, joined by ":\n\t",
		// whose inner kind is dropped because it equals the outer one.
		{errors.E(errors.Op(`store/remote("upspin.hdlfactory.com:443").Put`), errors.IO,
			errors.E(errors.Op("rpc.Invoke"), errors.IO, errors.Errorf("413 Request Entity Too Large: <html>"))), true},
		{errors.Str("store/remote(\"upspin.hdlfactory.com:443\").Put: I/O error:\n\trpc.Invoke: 413 Request Entity Too Large: <html>"), true},
		// Any reason phrase, or none.
		{errors.E(errors.Op("rpc.Invoke"), errors.IO, errors.Errorf("413 : x")), true},
		{errors.E(errors.Op("rpc.Invoke"), errors.IO, errors.Errorf("413 Too Big For Us: x")), true},
		// The store found the block invalid.
		{errors.E(errors.Invalid, errors.Str("bad block")), true},
		// Retried: a proxy can return these for a while.
		{errors.E(errors.IO, errors.Errorf("404 Not Found: no such route")), false},
		{errors.E(errors.IO, errors.Errorf("401 Unauthorized: x")), false},
		{errors.E(errors.IO, errors.Errorf("403 Forbidden: x")), false},
		{errors.E(errors.IO, errors.Errorf("503 Service Temporarily Unavailable: <html>")), false},
		{errors.E(errors.IO, errors.Errorf("429 Too Many Requests: slow down")), false},
		{errors.E(errors.IO, errors.Errorf("408 Request Timeout: idle")), false},
		{errors.E(errors.IO, errors.Errorf("400 Bad Request: x")), false},
		{errors.E(errors.IO, errors.Str("dial tcp: connection refused")), false},
		// "413" inside a reference or a body is not the status.
		{errors.E(errors.IO, errors.Str("DC413EB8: i/o timeout")), false},
		{errors.E(errors.IO, errors.Errorf("502 Bad Gateway: upstream said 413 Request Entity Too Large")), false},
		{errors.E(errors.Op("rpc.Invoke"), errors.IO, errors.Errorf("502 Bad Gateway: upstream: 413 Content Too Large")), false},
		{nil, false},
	} {
		if got := isPermanent(tc.err); got != tc.want {
			t.Errorf("isPermanent(%q) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

type fakeTimeoutErr struct{}

func (fakeTimeoutErr) Error() string   { return "operation timed out" }
func (fakeTimeoutErr) Timeout() bool   { return true }
func (fakeTimeoutErr) Temporary() bool { return true }

func TestIsTimeout(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		// Real transport and HTTP timeouts.
		{errors.E(errors.Op("rpc.Invoke"), errors.IO, errors.Str("dial tcp: i/o timeout")), true},
		{errors.E(errors.IO, context.DeadlineExceeded), true},
		{errors.E(errors.IO, fakeTimeoutErr{}), true},
		{errors.E(errors.Transient, errors.Str("request timeout")), true},
		{errors.E(errors.IO, errors.Errorf("408 Request Timeout: idle")), true},
		{errors.E(errors.Op(`store/remote("upspin.hdlfactory.com:443").Put`), errors.IO,
			errors.E(errors.Op("rpc.Invoke"), errors.IO, errors.Errorf("504 Gateway Timeout: <html>nginx</html>"))), true},
		{errors.Errorf("504 Gateway Time-out"), true},

		// HTTP 400 and "400" appearing in references or sizes are NOT timeouts (#144).
		{errors.E(errors.IO, errors.Errorf("400 Bad Request: malformed")), false},
		{errors.E(errors.Op("rpc.Invoke"), errors.IO, errors.Errorf("400 Bad Request: bad header")), false},
		{errors.E(errors.IO, errors.Str("ref A400BC12: connection refused")), false},
		{errors.E(errors.IO, errors.Str("size 400000: connection reset by peer")), false},

		// Other HTTP statuses are not timeouts, even if the body mentions timeout or 408/504.
		{errors.E(errors.IO, errors.Errorf("502 Bad Gateway: upstream 504 Gateway Timeout")), false},
		{errors.E(errors.IO, errors.Errorf("503 Service Temporarily Unavailable: proxy timeout")), false},
		{errors.E(errors.IO, errors.Errorf("413 Request Entity Too Large: body > 400 bytes")), false},

		// Non-IO/non-Transient Upspin error kinds are not timeouts.
		{errors.E(errors.Invalid, errors.Str("timeout parameter out of range")), false},
		{errors.E(errors.Permission, errors.Str("408 Request Timeout")), false},
		{errors.E(errors.NotExist, errors.Str("timeout")), false},
		{nil, false},
	} {
		if got := isTimeout(tc.err); got != tc.want {
			t.Errorf("isTimeout(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
