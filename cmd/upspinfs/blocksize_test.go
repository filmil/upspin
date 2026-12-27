// SPDX-License-Identifier: Apache-2.0

//go:build !windows
// +build !windows

package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"upspin.io/client"
	"upspin.io/flags"
	"upspin.io/upspin"
)

func TestBlockSizeFlagAndWrite(t *testing.T) {
	oldBlockSize := flags.BlockSize
	t.Cleanup(func() { flags.BlockSize = oldBlockSize })

	fs := flag.NewFlagSet("upspinfs", flag.ContinueOnError)
	flags.ParseArgsInto(fs, []string{"-blocksize=4096"}, flags.Server, extraFlags...)
	if flags.BlockSize != 4096 {
		t.Fatalf("flags.BlockSize = %d, want 4096", flags.BlockSize)
	}

	// Write a file larger than 4096 bytes through the mount and verify the
	// directory entry splits it into blocks of at most 4096 bytes (#145).
	data := bytes.Repeat([]byte("abcdefgh"), 1500) // 12000 bytes -> 3 blocks
	hostPath := filepath.Join(testConfig.root, "blocksize-test.dat")
	if err := os.WriteFile(hostPath, data, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Cleanup(func() { os.Remove(hostPath) })

	c := client.New(testConfig.cfg)
	de, err := c.Lookup(upspin.PathName(testConfig.user+"/blocksize-test.dat"), false)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if len(de.Blocks) != 3 {
		t.Fatalf("got %d blocks, want 3 (block sizes: %+v)", len(de.Blocks), de.Blocks)
	}
	for i, b := range de.Blocks {
		if b.Size > 4096 {
			t.Errorf("block %d size = %d, exceeds -blocksize=4096", i, b.Size)
		}
	}

	got, err := os.ReadFile(hostPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("read back %d bytes, want %d matching bytes", len(got), len(data))
	}
}
