// Copyright 2016 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package upspinserver

import (
	"testing"

	"upspin.io/bind"
	"upspin.io/config"
	"upspin.io/upspin"
)

func TestCredentialsHiding(t *testing.T) {
	testCases := []struct {
		input  []string
		output string
	}{
		{[]string{}, ""},
		{[]string{"token=apiToken"}, ""},
		{[]string{"gcpBucketName=bucket", "defaultACL=acl", "privateKeyData=key"}, "gcpBucketName=bucket defaultACL=acl"},
		{[]string{"b2csAccount=account", "b2csAppKey=key", "b2csBucketName=bucket"}, "b2csAccount=account b2csBucketName=bucket"},
		{[]string{"openstackContainer=upspin", "openstackRegion=region", "openstackAuthURL=url", "privateOpenstackTenantName=tenant",
			"privateOpenstackUsername=user", "privateOpenstackPassword=password", "privateOpenstackPassword=password"},
			"openstackContainer=upspin openstackRegion=region openstackAuthURL=url"},
	}
	for i, c := range testCases {
		output := fmtStoreConfig(c.input)
		if c.output != output {
			t.Errorf("case %d: got %v, want %v", i, output, c.output)
		}
	}
}

func TestEndpointStoreInProcess(t *testing.T) {
	ep := upspin.Endpoint{
		Transport: upspin.Remote,
		NetAddr:   "inprocess-self.invalid:443",
	}
	inner := &fakeStore{}
	if err := bind.RegisterStoreServerForEndpoint(ep, &endpointStore{StoreServer: inner, ep: ep}); err != nil {
		t.Fatalf("RegisterStoreServerForEndpoint: %v", err)
	}

	cfg := config.SetUserName(config.New(), "server@example.com")
	cfg = config.SetStoreEndpoint(cfg, ep)
	s, err := bind.StoreServer(cfg, ep)
	if err != nil {
		t.Fatalf("bind.StoreServer: %v", err)
	}
	if s.Endpoint() != ep {
		t.Fatalf("Endpoint() = %v, want %v", s.Endpoint(), ep)
	}
	if _, err := s.Put([]byte("block")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, _, _, err := s.Get("ref"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if inner.calls != 2 {
		t.Errorf("in-process store saw %d calls, want 2", inner.calls)
	}
}
