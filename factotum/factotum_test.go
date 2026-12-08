// Copyright 2017 The Upspin Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package factotum

import (
	"bytes"
	"crypto/elliptic"
	"crypto/mlkem"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"upspin.io/errors"
	"upspin.io/upspin"
)

func TestNewFromDir(t *testing.T) {
	const (
		pubKey    = "p256\n86754568856409436056886548963722747418663925733852968840719951502625645703023\n55374006944977701639377273685946154797448684848748065688191847332792959379206\n"
		secKey    = "33732563467898584041325590158539299810645722675081856412396066039103123277092\n"
		newPubKey = "p256\n6640270742675236934700552659758623510932789581985633007789325329362331148012\n68892645101823987570169861213316538980647268870890981023717754447508722389034\n"
		newSecKey = "73412709577437621283953284627141522517131750837511539431619352194608555895350\n"
	)

	cases := []struct {
		dir        string
		ok         bool
		public     upspin.PublicKey
		secret     string
		prevPublic upspin.PublicKey
		prevSecret string
	}{
		// Check that basic key parsing and parsing of archived keys works.
		{"ok", true, pubKey, secKey, "", ""},
		{"ok-archived", true, newPubKey, newSecKey, pubKey, secKey},
		// When we fail to parse the archived keys
		// we should see the current key as the previous key.
		{"bad-archived", true, newPubKey, newSecKey, newPubKey, newSecKey},
		// These should outright fail.
		{"bad", false, "", "", "", ""},
		{"empty", false, "", "", "", ""},
		{"mismatched", false, pubKey, secKey, "", ""},
	}
	for _, c := range cases {
		fi, err := NewFromDir(filepath.Join("testdata", c.dir))
		if err != nil {
			if c.ok {
				t.Errorf("NewFromDir(%q): %v", c.dir, err)
			}
			continue
		}
		if !c.ok {
			t.Errorf("NewFromDir(%q) returned nil error, expected error", c.dir)
			continue
		}
		f := fi.(*factotum)
		if got, want := f.keys[f.current].public, c.public; got != want {
			t.Errorf("NewFromDir(%q): got public key %q, want %q", c.dir, got, want)
		}
		if got, want := f.keys[f.current].private, c.secret; got != want {
			t.Errorf("NewFromDir(%q): got secret key %q, want %q", c.dir, got, want)
		}
		if c.prevPublic == "" {
			if f.current != f.previous {
				t.Errorf("NewFromDir(%q): expected no previous key, got %s", c.dir, f.previous)
			}
			continue
		}
		if got, want := f.keys[f.previous].public, c.prevPublic; got != want {
			t.Errorf("NewFromDir(%q): got previous public key %q, want %q", c.dir, got, want)
		}
		if got, want := f.keys[f.previous].private, c.prevSecret; got != want {
			t.Errorf("NewFromDir(%q): got previous secret key %q, want %q", c.dir, got, want)
		}
	}
}

func TestClean(t *testing.T) {
	f, err := NewFromDir(filepath.Join("testdata", "ok"))
	if err != nil {
		t.Errorf("NewFromDir(testdata/ok): %v", err)
	}
	fi1 := f.(*factotum)
	f, err = NewFromDir(filepath.Join("testdata", "comment"))
	if err != nil {
		t.Errorf("NewFromDir(testdata/comment): %v", err)
	}
	fi2 := f.(*factotum)
	d1 := fi1.keys[fi1.current].ecdsaKeyPair.D
	d2 := fi2.keys[fi2.current].ecdsaKeyPair.D
	if d1.Cmp(d2) != 0 {
		t.Errorf("NewFromDir: comment improperly affected key")
	}

}

func TestSign(t *testing.T) {
	fi, err := NewFromDir(filepath.Join("testdata", "ok"))
	if err != nil {
		t.Errorf("NewFromDir(testdata/ok): %v", err)
	}
	_, err = fi.Sign([]byte("this is too long a string for p256"))
	if err == nil {
		t.Errorf("factotum.Sing(longstring) should have failed")
	}
}

// TestNewFromDirPQ checks that a post-quantum key pair loads.
func TestNewFromDirPQ(t *testing.T) {
	// testdata/pq was made by "keygen -curve p256+mlkem768".
	fi, err := NewFromDir(filepath.Join("testdata", "pq"))
	if err != nil {
		t.Fatalf("NewFromDir(testdata/pq): %v", err)
	}
	f := fi.(*factotum)
	fk := f.keys[f.current]
	if fk.kem == nil {
		t.Fatal("NewFromDir(testdata/pq): no ML-KEM decapsulation key")
	}
	if !strings.HasPrefix(string(fk.public), "p256+mlkem768\n") {
		t.Errorf("NewFromDir(testdata/pq): public key type is %q", strings.SplitN(string(fk.public), "\n", 2)[0])
	}
	if got := len(fk.kem.Encapsulator().Bytes()); got != mlkem.EncapsulationKeySize768 {
		t.Errorf("NewFromDir(testdata/pq): encapsulation key has %d bytes, want %d", got, mlkem.EncapsulationKeySize768)
	}
	if f.current != f.previous {
		t.Errorf("NewFromDir(testdata/pq): expected no previous key")
	}
}

// TestNewFromDirPQArchived checks parsing of secret2.upspinkey records that
// hold post-quantum keys, which have two more lines than classic records.
func TestNewFromDirPQArchived(t *testing.T) {
	// testdata/pq-archived: current key is classic p256; the archive holds
	// a p256+mlkem768 record followed by a p384+mlkem768 record.
	fi, err := NewFromDir(filepath.Join("testdata", "pq-archived"))
	if err != nil {
		t.Fatalf("NewFromDir(testdata/pq-archived): %v", err)
	}
	f := fi.(*factotum)
	if got, want := len(f.keys), 3; got != want {
		t.Fatalf("NewFromDir(testdata/pq-archived): loaded %d keys, want %d", got, want)
	}
	cur := f.keys[f.current]
	if !strings.HasPrefix(string(cur.public), "p256\n") || cur.kem != nil {
		t.Errorf("NewFromDir(testdata/pq-archived): current key should be classic p256")
	}
	prev := f.keys[f.previous]
	if !strings.HasPrefix(string(prev.public), "p384+mlkem768\n") || prev.kem == nil {
		t.Errorf("NewFromDir(testdata/pq-archived): previous key should be p384+mlkem768")
	}
	if strings.Contains(prev.private, "#") || strings.Count(prev.private, "\n") != 2 {
		t.Errorf("NewFromDir(testdata/pq-archived): archived private key not cleaned: %q", prev.private)
	}
	// An archived post-quantum key must still decapsulate, so that data
	// wrapped for it before a rotation stays readable.
	ek, err := ParseEncapsulationKey(prev.public)
	if err != nil {
		t.Fatal(err)
	}
	want, ct := ek.Encapsulate()
	got, err := fi.(Decapsulator).Decapsulate(KeyHash(prev.public), ct)
	if err != nil {
		t.Fatalf("Decapsulate with archived key: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Decapsulate with archived key: shared secret mismatch")
	}
}

func TestDecapsulate(t *testing.T) {
	fi, err := NewFromDir(filepath.Join("testdata", "pq"))
	if err != nil {
		t.Fatalf("NewFromDir(testdata/pq): %v", err)
	}
	pub := fi.PublicKey()
	hash := KeyHash(pub)
	ek, err := ParseEncapsulationKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	want, ct := ek.Encapsulate()
	if got := len(ct); got != mlkem.CiphertextSize768 {
		t.Errorf("ciphertext has %d bytes, want %d", got, mlkem.CiphertextSize768)
	}
	got, err := fi.(Decapsulator).Decapsulate(hash, ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Decapsulate: shared secret mismatch")
	}

	// Unknown key hash.
	if _, err := fi.(Decapsulator).Decapsulate([]byte("no such key"), ct); !errors.Is(errors.NotExist, err) {
		t.Errorf("Decapsulate with unknown hash: got %v, want NotExist", err)
	}
	// Ciphertext of the wrong length.
	if _, err := fi.(Decapsulator).Decapsulate(hash, ct[:len(ct)-1]); !errors.Is(errors.Invalid, err) {
		t.Errorf("Decapsulate with short ciphertext: got %v, want Invalid", err)
	}
	// A tampered ciphertext is not an error: ML-KEM rejects implicitly by
	// returning an unrelated secret. Callers must authenticate the result.
	bad := append([]byte(nil), ct...)
	bad[0] ^= 1
	other, err := fi.(Decapsulator).Decapsulate(hash, bad)
	if err != nil {
		t.Fatalf("Decapsulate with tampered ciphertext: %v", err)
	}
	if bytes.Equal(other, want) {
		t.Errorf("Decapsulate with tampered ciphertext returned the real secret")
	}
	// A classic key cannot decapsulate.
	fc, err := NewFromDir(filepath.Join("testdata", "ok"))
	if err != nil {
		t.Fatalf("NewFromDir(testdata/ok): %v", err)
	}
	if _, err := fc.(Decapsulator).Decapsulate(KeyHash(fc.PublicKey()), ct); !errors.Is(errors.Invalid, err) {
		t.Errorf("Decapsulate with classic key: got %v, want Invalid", err)
	}
}

func TestParseKeyType(t *testing.T) {
	cases := []struct {
		name  string
		curve elliptic.Curve
		kem   KEM
		ok    bool
	}{
		{"p256", elliptic.P256(), NoKEM, true},
		{"p384", elliptic.P384(), NoKEM, true},
		{"p521", elliptic.P521(), NoKEM, true},
		{"p256+mlkem768", elliptic.P256(), MLKEM768, true},
		{"p384+mlkem768", elliptic.P384(), MLKEM768, true},
		{"p521+mlkem1024", elliptic.P521(), MLKEM1024, true},
		// Mixed strengths are refused.
		{"p256+mlkem1024", nil, NoKEM, false},
		{"p384+mlkem1024", nil, NoKEM, false},
		{"p521+mlkem768", nil, NoKEM, false},
		{"", nil, NoKEM, false},
		{"p123", nil, NoKEM, false},
		{"p256+", nil, NoKEM, false},
		{"p256+mlkem512", nil, NoKEM, false},
		{"mlkem768", nil, NoKEM, false},
		{"p256+mlkem768+mlkem768", nil, NoKEM, false},
	}
	for _, c := range cases {
		curve, kem, err := ParseKeyType(c.name)
		if (err == nil) != c.ok {
			t.Errorf("ParseKeyType(%q): err %v, want ok=%t", c.name, err, c.ok)
			continue
		}
		if !c.ok {
			if !errors.Is(errors.Invalid, err) {
				t.Errorf("ParseKeyType(%q): got %v, want Invalid", c.name, err)
			}
			continue
		}
		if curve != c.curve || kem != c.kem {
			t.Errorf("ParseKeyType(%q) = %v, %q; want %v, %q", c.name, curve.Params().Name, kem, c.curve.Params().Name, c.kem)
		}
	}
	// Every listed key type parses.
	for _, name := range KeyTypes {
		if _, _, err := ParseKeyType(name); err != nil {
			t.Errorf("ParseKeyType(%q) from KeyTypes: %v", name, err)
		}
	}
}

func TestParseEncapsulationKey(t *testing.T) {
	fi, err := NewFromDir(filepath.Join("testdata", "pq"))
	if err != nil {
		t.Fatalf("NewFromDir(testdata/pq): %v", err)
	}
	pub := fi.PublicKey()
	lines := strings.Split(string(pub), "\n")
	if len(lines) != 5 {
		t.Fatalf("post-quantum public key has %d lines, want 4 plus a terminator", len(lines)-1)
	}

	ek, err := ParseEncapsulationKey(pub)
	if err != nil {
		t.Fatalf("ParseEncapsulationKey: %v", err)
	}
	if got := len(ek.Bytes()); got != mlkem.EncapsulationKeySize768 {
		t.Errorf("encapsulation key has %d bytes, want %d", got, mlkem.EncapsulationKeySize768)
	}
	// ParsePublicKey also accepts the key and returns the ECDSA part.
	if _, err := ParsePublicKey(pub); err != nil {
		t.Errorf("ParsePublicKey(post-quantum key): %v", err)
	}

	// A classic key has no KEM.
	classic := upspin.PublicKey(strings.Join([]string{"p256", lines[1], lines[2]}, "\n") + "\n")
	if _, err := ParseEncapsulationKey(classic); !errors.Is(errors.NotExist, err) {
		t.Errorf("ParseEncapsulationKey(classic key): got %v, want NotExist", err)
	}
	// A post-quantum key type without its fourth line is malformed.
	missing := upspin.PublicKey(strings.Join(lines[:3], "\n") + "\n")
	if _, err := ParseEncapsulationKey(missing); !errors.Is(errors.Invalid, err) {
		t.Errorf("ParseEncapsulationKey(missing line): got %v, want Invalid", err)
	}
	if _, err := ParsePublicKey(missing); !errors.Is(errors.Invalid, err) {
		t.Errorf("ParsePublicKey(missing line): got %v, want Invalid", err)
	}
	// So is one whose fourth line is not an encapsulation key.
	garbage := upspin.PublicKey(strings.Join([]string{lines[0], lines[1], lines[2], "bm90IGEga2V5"}, "\n") + "\n")
	if _, err := ParseEncapsulationKey(garbage); !errors.Is(errors.Invalid, err) {
		t.Errorf("ParseEncapsulationKey(garbage): got %v, want Invalid", err)
	}
}

// TestNewFromKeysPQMismatch checks that the private key must match both
// parts of a post-quantum public key.
func TestNewFromKeysPQMismatch(t *testing.T) {
	read := func(dir, name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub := read("pq", "public.upspinkey")
	priv := read("pq", "secret.upspinkey")
	if _, err := NewFromKeys(pub, priv, nil); err != nil {
		t.Fatalf("NewFromKeys(pq): %v", err)
	}
	// Only the ECDSA scalar: too few lines for a post-quantum key.
	scalar := priv[:bytes.IndexByte(priv, '\n')+1]
	if _, err := NewFromKeys(pub, scalar, nil); err == nil {
		t.Error("NewFromKeys(pq public, classic private): expected error")
	}
	// The right scalar with another key's ML-KEM seed.
	otherPriv := read("pq-archived", "secret2.upspinkey")
	otherLines := strings.Split(string(otherPriv), "\n")
	// The second archived record is p384+mlkem768; its seed is on line 13
	// (record header, four public lines, D, seed; twice).
	wrongSeed := append(append([]byte(nil), scalar...), []byte(otherLines[13]+"\n")...)
	if _, err := NewFromKeys(pub, wrongSeed, nil); err == nil {
		t.Error("NewFromKeys(pq public, wrong ML-KEM seed): expected error")
	}
}

// TestKeyLengthLimits checks that oversized key material is rejected by a
// length check before any parsing, and that the fixtures fit under the
// limits with room to spare.
func TestKeyLengthLimits(t *testing.T) {
	read := func(dir, name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub := read("pq", "public.upspinkey")
	priv := read("pq", "secret.upspinkey")
	archive := read("pq-archived", "secret2.upspinkey")
	if len(pub) > MaxPublicKeyLen/2 || len(priv) > MaxPrivateKeyLen/2 || len(archive) > MaxArchiveLen/64 {
		t.Errorf("fixtures too close to the limits: pub %d, priv %d, archive %d", len(pub), len(priv), len(archive))
	}

	// A public key of digits that would cost a big.Int parse is refused
	// by length, and cheaply.
	huge := []byte("p256\n" + strings.Repeat("9", MaxPublicKeyLen) + "\n1\n")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := ParsePublicKey(upspin.PublicKey(huge))
	runtime.ReadMemStats(&after)
	if !errors.Is(errors.Invalid, err) {
		t.Errorf("oversized public key: got %v, want Invalid", err)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 4*uint64(len(huge)) {
		t.Errorf("oversized public key allocated %d bytes for %d of input", alloc, len(huge))
	}
	if _, err := ParseEncapsulationKey(upspin.PublicKey(huge)); !errors.Is(errors.Invalid, err) {
		t.Errorf("oversized key to ParseEncapsulationKey: got %v, want Invalid", err)
	}
	if _, err := NewFromKeys(pub, append(priv, make([]byte, MaxPrivateKeyLen)...), nil); !errors.Is(errors.Invalid, err) {
		t.Errorf("oversized private key: got %v, want Invalid", err)
	}
	if _, err := NewFromKeys(pub, priv, make([]byte, MaxArchiveLen+1)); !errors.Is(errors.Invalid, err) {
		t.Errorf("oversized archive: got %v, want Invalid", err)
	}
	// Under the limit, a malformed record is reported as before (an
	// archive too short for one record is skipped, as it always was).
	if _, err := NewFromKeys(pub, priv, []byte("# EE\ngarbage\n1\n2\n3\n")); err == nil {
		t.Errorf("malformed archive record: expected error")
	}
}

// The fuzz targets below feed the key parsers input a keyserver or a key
// file could hand them. They must not panic; every failure must be an
// error. The seed corpus under testdata/fuzz holds the fixtures and a few
// malformed variants; bazel test runs the seeds, and a longer run is
//
//	bazel run @rules_go//go -- test -run=^$ -fuzz=FuzzParsePublicKey -fuzztime=60s ./factotum
//
// which writes any crasher it finds into testdata/fuzz so it stays a
// regression test.

func fixture(f *testing.F, dir, name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", dir, name))
	if err != nil {
		f.Fatal(err)
	}
	return b
}

func FuzzParsePublicKey(f *testing.F) {
	f.Add(fixture(f, "ok", "public.upspinkey"))
	f.Add(fixture(f, "pq", "public.upspinkey"))
	f.Add([]byte("p256\n1\n2\n"))
	f.Add([]byte("p256+mlkem768\n1\n2\nAAAA\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParsePublicKey(upspin.PublicKey(b))
	})
}

func FuzzParseEncapsulationKey(f *testing.F) {
	f.Add(fixture(f, "pq", "public.upspinkey"))
	f.Add(fixture(f, "ok", "public.upspinkey"))
	f.Add([]byte("p256+mlkem768\n1\n2\n!!!!\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseEncapsulationKey(upspin.PublicKey(b))
	})
}

func FuzzParsePrivateKey(f *testing.F) {
	pq := fixture(f, "pq", "public.upspinkey")
	classic := fixture(f, "ok", "public.upspinkey")
	f.Add(pq, fixture(f, "pq", "secret.upspinkey"))
	f.Add(classic, fixture(f, "ok", "secret.upspinkey"))
	f.Add(pq, []byte("1\n"))
	f.Add(classic, []byte("1\n2\n"))
	f.Add(pq, []byte("1\n!!!!\n"))
	f.Fuzz(func(t *testing.T, pub, priv []byte) {
		NewFromKeys(pub, priv, nil)
	})
}

func FuzzSecret2Archive(f *testing.F) {
	pub := fixture(f, "pq-archived", "public.upspinkey")
	priv := fixture(f, "pq-archived", "secret.upspinkey")
	f.Add(fixture(f, "pq-archived", "secret2.upspinkey"))
	f.Add(fixture(f, "ok-archived", "secret2.upspinkey"))
	f.Add(fixture(f, "bad-archived", "secret2.upspinkey"))
	f.Add([]byte("# EE\np256+mlkem768\n1\n2\n"))
	f.Add([]byte("# EE\n"))
	f.Fuzz(func(t *testing.T, archived []byte) {
		NewFromKeys(pub, priv, archived)
	})
}

// TestArchiveConfusion feeds the secret2.upspinkey parser records that do
// not belong together and checks that each ends in errors.Invalid with
// the current key still loaded, never in a wrong key or a panic.
func TestArchiveConfusion(t *testing.T) {
	read := func(dir, name string) string {
		b, err := os.ReadFile(filepath.Join("testdata", dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	pub, priv := read("pq", "public.upspinkey"), read("pq", "secret.upspinkey")
	okPub, okPriv := read("ok", "public.upspinkey"), read("ok", "secret.upspinkey")
	cases := map[string]string{
		"classic public with post-quantum private":    "# EE\n" + okPub + priv,
		"post-quantum public with classic private":    "# EE\n" + pub + okPriv,
		"post-quantum public with another key's seed": "# EE\n" + pub + strings.SplitN(priv, "\n", 2)[0] + "\n" + strings.SplitN(read("pq-archived", "secret2.upspinkey"), "\n", 14)[13] + "\n",
		"unknown key type":                            "# EE\np256+mlkem512\n1\n2\n3\n4\n5\n",
		"mixed strengths":                             "# EE\np256+mlkem1024\n1\n2\n3\n4\n5\n",
	}
	for name, archive := range cases {
		f, err := NewFromKeys([]byte(pub), []byte(priv), []byte(archive))
		if !errors.Is(errors.Invalid, err) {
			t.Errorf("%s: got %v, want Invalid", name, err)
		}
		if f == nil || f.PublicKey() != upspin.PublicKey(pub) {
			t.Errorf("%s: current key not loaded", name)
		}
	}
}

// TestArchivedPublicKeys checks that ArchivedPublicKeys lists every key of
// secret2.upspinkey, sorted, and never the current key; that it follows
// Pop; and that it works through a wrapper that forwards the method.
func TestArchivedPublicKeys(t *testing.T) {
	for dir, want := range map[string]int{"ok": 0, "ok-archived": 1, "pq-archived": 2} {
		f, err := NewFromDir(filepath.Join("testdata", dir))
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		keys := ArchivedPublicKeys(f)
		if len(keys) != want {
			t.Errorf("%s: %d archived keys, want %d", dir, len(keys), want)
		}
		if !sort.SliceIsSorted(keys, func(i, j int) bool { return keys[i] < keys[j] }) {
			t.Errorf("%s: archived keys not sorted", dir)
		}
		for _, k := range keys {
			if k == f.PublicKey() {
				t.Errorf("%s: the current key is listed as archived", dir)
			}
			if _, err := f.PublicKeyFromHash(KeyHash(k)); err != nil {
				t.Errorf("%s: archived key not known to the factotum: %v", dir, err)
			}
		}
		if want == 0 {
			continue
		}
		// Pop makes the previous key current, and the old current key
		// becomes an archived one: as many keys as before, minus the
		// popped one, plus the old current one.
		popped := f.Pop()
		pk := ArchivedPublicKeys(popped)
		if len(pk) != want {
			t.Errorf("%s: after Pop, %d archived keys, want %d", dir, len(pk), want)
		}
		has := func(keys []upspin.PublicKey, k upspin.PublicKey) bool {
			for _, x := range keys {
				if x == k {
					return true
				}
			}
			return false
		}
		if has(pk, popped.PublicKey()) {
			t.Errorf("%s: after Pop, the current key is listed as archived", dir)
		}
		if !has(pk, f.PublicKey()) {
			t.Errorf("%s: after Pop, the old current key is not listed", dir)
		}
		// A wrapper that forwards the method keeps the keys.
		if got := ArchivedPublicKeys(forwarding{f}); len(got) != want {
			t.Errorf("%s: through a wrapper, %d archived keys, want %d", dir, len(got), want)
		}
		// One that does not forward it has none.
		if got := ArchivedPublicKeys(plainWrapper{f}); got != nil {
			t.Errorf("%s: through a plain wrapper, got %d keys, want none", dir, len(got))
		}
	}
	if keys := ArchivedPublicKeys(nil); keys != nil {
		t.Errorf("ArchivedPublicKeys(nil) = %v, want nil", keys)
	}
	if keys := ArchivedPublicKeys((*factotum)(nil)); keys != nil {
		t.Errorf("ArchivedPublicKeys of a nil *factotum = %v, want nil", keys)
	}
}

// plainWrapper wraps a Factotum without forwarding ArchivedPublicKeys.
type plainWrapper struct{ upspin.Factotum }

// forwarding wraps a Factotum and forwards ArchivedPublicKeys.
type forwarding struct{ upspin.Factotum }

func (w forwarding) ArchivedPublicKeys() []upspin.PublicKey { return ArchivedPublicKeys(w.Factotum) }
