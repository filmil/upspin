// SPDX-License-Identifier: Apache-2.0

package dircache

import (
	"bytes"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"upspin.io/bind"
	"upspin.io/config"
	"upspin.io/errors"
	"upspin.io/log"
	"upspin.io/upspin"
)

type watchTestDir struct {
	upspin.DirServer
	mu      sync.Mutex
	calls   int
	actions []func(done <-chan struct{}) (<-chan upspin.Event, error)
}

func (d *watchTestDir) Dial(upspin.Config, upspin.Endpoint) (upspin.Service, error) { return d, nil }
func (d *watchTestDir) Endpoint() upspin.Endpoint {
	return upspin.Endpoint{Transport: upspin.InProcess}
}
func (d *watchTestDir) Close() {}

func (d *watchTestDir) Watch(_ upspin.PathName, _ int64, done <-chan struct{}) (<-chan upspin.Event, error) {
	d.mu.Lock()
	idx := d.calls
	d.calls++
	var fn func(<-chan struct{}) (<-chan upspin.Event, error)
	if idx < len(d.actions) {
		fn = d.actions[idx]
	}
	d.mu.Unlock()
	if fn != nil {
		return fn(done)
	}
	ch := make(chan upspin.Event)
	go func() {
		<-done
		close(ch)
	}()
	return ch, nil
}

func TestWatcherLogsCleanCloseAtInfoAndReconnectErrorAtError(t *testing.T) {
	ep := upspin.Endpoint{Transport: upspin.InProcess}
	reconnected := make(chan struct{})
	failed := make(chan struct{})

	dir := &watchTestDir{
		actions: []func(done <-chan struct{}) (<-chan upspin.Event, error){
			// 1st Watch: established and closed cleanly (e.g. proxy idle timeout).
			func(<-chan struct{}) (<-chan upspin.Event, error) {
				ch := make(chan upspin.Event)
				close(ch)
				return ch, nil
			},
			// 2nd Watch: reconnect fails with an I/O error.
			func(<-chan struct{}) (<-chan upspin.Event, error) {
				close(failed)
				return nil, errors.E(errors.IO, "dial tcp: connection refused")
			},
			// 3rd Watch: reconnect succeeds and stays open until stopped.
			func(done <-chan struct{}) (<-chan upspin.Event, error) {
				close(reconnected)
				ch := make(chan upspin.Event)
				go func() {
					<-done
					close(ch)
				}()
				return ch, nil
			},
		},
	}
	if err := bind.RegisterDirServer(upspin.InProcess, dir); err != nil {
		t.Fatalf("RegisterDirServer: %v", err)
	}

	var buf bytes.Buffer
	oldLevel := log.GetLevel()
	log.SetOutput(&buf)
	log.SetLevel("error")
	t.Cleanup(func() {
		log.SetLevel(oldLevel)
		log.SetOutput(os.Stderr)
	})

	cfg := config.SetUserName(config.New(), "alice@example.com")
	d := &proxiedDir{
		l:     &clog{cfg: cfg},
		user:  "alice@example.com",
		die:   make(chan bool),
		dying: make(chan bool),
		wake:  make(chan bool, 4),
	}
	go d.watcher(ep)

	// Wake retries quickly instead of waiting for backoff.
	go func() {
		for {
			select {
			case <-reconnected:
				return
			case <-time.After(10 * time.Millisecond):
				select {
				case d.wake <- true:
				default:
				}
			}
		}
	}()

	select {
	case <-failed:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reconnect failure")
	}
	select {
	case <-reconnected:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reconnect")
	}
	d.close()

	logged := buf.String()
	if strings.Contains(logged, "Watch event stream closed") {
		t.Errorf("clean Watch stream close was logged at error level:\n%s", logged)
	}
	if !strings.Contains(logged, "connection refused") {
		t.Errorf("failed Watch reconnect was not logged at error level:\n%s", logged)
	}
}
