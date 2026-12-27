// Copyright 2016 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package rpc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/golang/protobuf/proto"

	"upspin.io/bind"
	"upspin.io/cache"
	"upspin.io/cloud/https"
	"upspin.io/config"
	"upspin.io/errors"
	"upspin.io/factotum"
	keyinprocess "upspin.io/key/inprocess"
	"upspin.io/key/usercache"
	"upspin.io/log"
	testdata "upspin.io/rpc/testdata"
	"upspin.io/test/testutil"
	"upspin.io/upspin"
)

var (
	joePublic = upspin.PublicKey("p256\n104278369061367353805983276707664349405797936579880352274235000127123465616334\n26941412685198548642075210264642864401950753555952207894712845271039438170192\n")
	joeUser   = upspin.UserName("joe@blow.com")
	srv       *server
	cli       *client
)

var payloads = []string{
	"The wren",
	"Earns his living",
	"Noiselessly.",
	// - Kobayahsi Issa
}

func lookup(user upspin.UserName) (upspin.PublicKey, error) {
	if user == joeUser {
		return upspin.PublicKey(joePublic), nil
	}
	return "", errors.E(errors.NotExist, "No user here")
}

type server struct {
	t         *testing.T
	iteration int
}

func startServer(t *testing.T) (port string) {
	srv = &server{t: t}
	var err error
	port, err = testutil.PickPort()
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.SetUserName(config.New(), "server@upspin.io")
	cfg = config.SetKeyEndpoint(cfg, upspin.Endpoint{Transport: upspin.InProcess})
	http.Handle("/api/Server/", NewServer(cfg, Service{
		Name: "Server",
		Methods: map[string]Method{
			"Echo": srv.Echo,
		},
		UnauthenticatedMethods: map[string]UnauthenticatedMethod{
			"UnauthenticatedEcho": srv.UnauthenticatedEcho,
		},
		Streams: map[string]Stream{
			"Count": srv.Count,
		},
		Lookup: lookup,
	}))

	ready := make(chan struct{})
	go https.ListenAndServe(ready, &https.Options{
		Addr: fmt.Sprintf("localhost:%s", port),
	})
	<-ready
	return port
}

func (s *server) UnauthenticatedEcho(reqBytes []byte) (pb.Message, error) {
	var req testdata.EchoRequest
	if err := pb.Unmarshal(reqBytes, &req); err != nil {
		return nil, err
	}
	if req.Payload == payloads[s.iteration] {
		resp := &testdata.EchoResponse{
			Payload: payloads[s.iteration],
		}
		log.Printf("Server: UnauthenticatedEcho response: %q", resp.Payload)
		s.iteration++
		return resp, nil
	}
	s.t.Fatalf("iteration %d: invalid request %q", s.iteration, req.Payload)
	return nil, nil // not reached
}

func (s *server) Echo(session Session, reqBytes []byte) (pb.Message, error) {
	var req testdata.EchoRequest
	if err := pb.Unmarshal(reqBytes, &req); err != nil {
		return nil, err
	}
	if session.User() != joeUser {
		s.t.Fatalf("Expected user %q, got %q", joeUser, session.User())
	}
	if req.Payload == payloads[s.iteration] {
		resp := &testdata.EchoResponse{
			Payload: payloads[s.iteration],
		}
		log.Printf("Server: Echo response: %q", resp.Payload)
		s.iteration++
		return resp, nil
	}
	s.t.Fatalf("iteration %d: invalid request %q", s.iteration, req.Payload)
	return nil, nil // not reached
}

func (s *server) Count(session Session, reqBytes []byte, done <-chan struct{}) (<-chan pb.Message, error) {
	var req testdata.CountRequest
	if err := pb.Unmarshal(reqBytes, &req); err != nil {
		return nil, err
	}
	log.Printf("Server: Count request: %d", req.Start)

	out := make(chan pb.Message)
	go func() {
		defer close(out)
		for i := req.Start; i < req.Start+req.Count; i++ {
			resp := &testdata.CountResponse{
				Number: i,
			}
			select {
			case out <- resp:
			case <-done:
				return
			}
		}
	}()
	return out, nil
}

type client struct {
	Client   // For sessions and Close.
	reqCount int
}

func (c *client) UnauthenticatedEcho(t *testing.T, payload string) (response string) {
	req := &testdata.EchoRequest{
		Payload: payload,
	}
	resp := new(testdata.EchoResponse)
	log.Printf("Client: UnauthenticatedEcho request: %q", req.Payload)
	if err := c.Invoke("Server/UnauthenticatedEcho", req, resp, nil, nil); err != nil {
		t.Fatal(err)
	}
	c.reqCount++
	return resp.Payload
}

func (c *client) Echo(t *testing.T, payload string) (response string) {
	req := &testdata.EchoRequest{
		Payload: payload,
	}
	resp := new(testdata.EchoResponse)
	log.Printf("Client: Echo request: %q", req.Payload)
	if err := c.Invoke("Server/Echo", req, resp, nil, nil); err != nil {
		t.Fatal(err)
	}
	c.reqCount++
	return resp.Payload
}

func (c *client) Count(t *testing.T, start, count int32) {
	req := &testdata.CountRequest{
		Start: start,
		Count: count,
	}
	stream := make(countStream)
	done := make(chan struct{})
	errc := make(chan error, 1)
	go func() {
		defer close(done)
		for i := int32(0); ; i++ {
			resp, ok := <-stream
			if !ok {
				if i == count {
					break
				}
				errc <- errors.Errorf("stream closed after receiving %v items, want %v", i, count)
			}
			log.Printf("Client: Count response: %d", resp.Number)
			if got, want := resp.Number, start+int32(i); got != want {
				errc <- errors.Errorf("stream message out of order, got %v want %v", got, want)
			}
		}
		errc <- nil
	}()
	if err := c.Invoke("Server/Count", req, nil, stream, done); err != nil {
		t.Fatal("Count:", err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

type countStream chan *testdata.CountResponse

func (s countStream) Send(b []byte, done <-chan struct{}) error {
	e := new(testdata.CountResponse)
	if err := pb.Unmarshal(b, e); err != nil {
		return err
	}
	select {
	case s <- e:
	case <-done:
	}
	return nil
}

func (s countStream) Close() {
	close(s)
}

func (s countStream) Error(err error) {
}

func startClient(port string, user upspin.UserName) {
	cfg := config.SetUserName(config.New(), user)

	userDir := "test"
	if user == joeUser {
		userDir = "joe"
	}
	f, err := factotum.NewFromDir(testutil.Repo("key", "testdata", userDir))
	if err != nil {
		log.Fatal(err)
	}
	cfg = config.SetFactotum(cfg, f)
	cfg = config.SetValue(cfg, "tlscerts", "testdata/")

	// Try a few times because the server may not be up yet.
	var authClient Client
	for i := 0; i < 10; i++ {
		authClient, err = NewClient(cfg, upspin.NetAddr("localhost:"+port), Secure, upspin.Endpoint{})
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		log.Fatal(err)
	}
	cli = &client{
		Client: authClient,
	}
}

func TestAll(t *testing.T) {
	port := startServer(t)
	startClient(port, joeUser)

	// Inject testing into the server.
	srv.t = t

	// Test authenticated method.
	srv.iteration = 0
	cli.reqCount = 0
	for i := range payloads {
		response := cli.Echo(t, payloads[i])
		if response != payloads[i] {
			t.Errorf("Payload %d: Expected response %q, got %q", i, payloads[i], response)
		}
	}
	if srv.iteration != len(payloads) {
		t.Errorf("Expected server to be on iteration %d, was on %d", len(payloads), srv.iteration)
	}
	if cli.reqCount != srv.iteration {
		t.Errorf("Expected client to be on iteration %d, was on %d", srv.iteration, cli.reqCount)
	}

	// Test authenticated stream.
	cli.Count(t, 0, 5)

	// Test that the client retries authentication properly
	// when the server forgets the auth token.
	srv.iteration = 0
	// Ensure we have an auth token.
	response := cli.Echo(t, payloads[0])
	if response != payloads[0] {
		t.Errorf("Payload %d: Expected response %q, got %q", 0, payloads[0], response)
	}
	// Server forgets all auth tokens.
	sessionCache = cache.NewLRU(100)
	// Try again and it works.
	response = cli.Echo(t, payloads[1])
	if response != payloads[1] {
		t.Errorf("Payload %d: Expected response %q, got %q", 1, payloads[1], response)
	}

	// Test unauthenticated method.
	startClient(port, "unknown@user.com")
	srv.iteration = 0
	cli.reqCount = 0
	for i := range payloads {
		response := cli.UnauthenticatedEcho(t, payloads[i])
		if response != payloads[i] {
			t.Errorf("Payload %d: Expected response %q, got %q", i, payloads[i], response)
		}
	}
	if srv.iteration != len(payloads) {
		t.Errorf("Expected server to be on iteration %d, was on %d", len(payloads), srv.iteration)
	}
	if cli.reqCount != srv.iteration {
		t.Errorf("Expected client to be on iteration %d, was on %d", srv.iteration, cli.reqCount)
	}
}

type recordingStream struct {
	msgs [][]byte
	errs []error
	done bool
}

func (s *recordingStream) Send(b []byte, _ <-chan struct{}) error {
	s.msgs = append(s.msgs, append([]byte(nil), b...))
	return nil
}

func (s *recordingStream) Error(err error) { s.errs = append(s.errs, err) }
func (s *recordingStream) Close()          { s.done = true }

// TestDecodeStreamCleanEOF checks that a stream closed cleanly between
// messages (returning io.EOF from io.ReadFull) closes without emitting a
// spurious I/O error (#142), while a mid-message truncation still reports an
// error.
func TestDecodeStreamCleanEOF(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("OK")
	payload := []byte("hello")
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	buf.Write(hdr[:])
	buf.Write(payload)

	st := &recordingStream{}
	done := make(chan struct{})
	decodeStream(st, io.NopCloser(bytes.NewReader(buf.Bytes())), done)
	if !st.done {
		t.Fatal("stream was not closed")
	}
	if len(st.errs) != 0 {
		t.Errorf("clean EOF produced errors: %v", st.errs)
	}
	if len(st.msgs) != 1 || string(st.msgs[0]) != "hello" {
		t.Errorf("got messages %q, want [hello]", st.msgs)
	}

	// Truncated message payload must still report an I/O error.
	var trunc bytes.Buffer
	trunc.WriteString("OK")
	binary.BigEndian.PutUint32(hdr[:], 10)
	trunc.Write(hdr[:])
	trunc.WriteString("short")
	st2 := &recordingStream{}
	decodeStream(st2, io.NopCloser(bytes.NewReader(trunc.Bytes())), done)
	if len(st2.errs) != 1 {
		t.Errorf("truncated message produced %d errors (%v), want 1", len(st2.errs), st2.errs)
	}
}

// TestRotatedKeyRefreshesUserCache verifies that when a client authenticates
// with a newly rotated key while the server still has the old key cached in
// usercache, the server refreshes the cache and accepts the new key (#146).
func TestRotatedKeyRefreshesUserCache(t *testing.T) {
	usercache.ResetGlobal()
	t.Cleanup(usercache.ResetGlobal)

	ks := keyinprocess.New()
	// Register an InProcess key server wrapped in usercache.Global (ignore
	// already-registered if another test registered InProcess).
	_ = bind.RegisterKeyServer(upspin.InProcess, usercache.Global(ks))

	oldFactotum, err := factotum.NewFromDir(testutil.Repo("key", "testdata", "test"))
	if err != nil {
		t.Fatal(err)
	}
	newFactotum, err := factotum.NewFromDir(testutil.Repo("key", "testdata", "joe"))
	if err != nil {
		t.Fatal(err)
	}

	const rotatingUser upspin.UserName = "rotating@example.com"
	ep := upspin.Endpoint{Transport: upspin.InProcess}
	serverCfg := config.SetUserName(config.New(), "server@example.com")
	serverCfg = config.SetKeyEndpoint(serverCfg, ep)

	// Put the old key into the key server and prime the server's usercache.
	boundKS, err := bind.KeyServer(serverCfg, ep)
	if err != nil {
		t.Fatal(err)
	}
	if err := boundKS.Put(&upspin.User{Name: rotatingUser, PublicKey: oldFactotum.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	if _, err := boundKS.Lookup(rotatingUser); err != nil {
		t.Fatal(err)
	}

	// Rotate the user's key directly on the backing key server, leaving the
	// server's usercache holding the stale old key.
	if err := ks.Put(&upspin.User{Name: rotatingUser, PublicKey: newFactotum.PublicKey()}); err != nil {
		t.Fatal(err)
	}

	s := NewServer(serverCfg, Service{Name: "Test"}).(*serverImpl)

	// Authenticate as rotatingUser signed with the NEW key.
	clientCfg := config.SetUserName(config.New(), rotatingUser)
	clientCfg = config.SetFactotum(clientCfg, newFactotum)
	authMsg, err := signUser(clientCfg, clientAuthMagic, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "https://example.com:443/api/Test/Op", nil)
	req.Host = "example.com:443"
	req.Header.Set(authRequestHeader, strings.Join(authMsg, ","))
	rec := httptest.NewRecorder()

	sess, err := s.SessionForRequest(rec, req)
	if err != nil {
		t.Fatalf("SessionForRequest with rotated key failed: %v", err)
	}
	if sess.User() != rotatingUser {
		t.Fatalf("session user = %q, want %q", sess.User(), rotatingUser)
	}
}
