// SPDX-License-Identifier: Apache-2.0

//go:build !windows
// +build !windows

package main // import "upspin.io/cmd/upspinfs"

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"upspin.io/third_party/fuse"
	"upspin.io/upspin"
	"upspin.io/version"
)

const (
	// statusDirName is the synthetic root directory holding live status files.
	statusDirName = ".status"
	// rootReadmeName is the synthetic README file at the mount root.
	rootReadmeName = "README.md"
	// rootAgentsName is the synthetic agent instructions file at the mount root.
	rootAgentsName = "AGENTS.md"

	// Synthetic file names inside .status/.
	statusDaemonName = "daemon"
	statusUsersName  = "users"
	statusCacheName  = "cache"

	statusDaemonPath = upspin.PathName(statusDirName + "/" + statusDaemonName)
	statusUsersPath  = upspin.PathName(statusDirName + "/" + statusUsersName)
	statusCachePath  = upspin.PathName(statusDirName + "/" + statusCacheName)
)

// isSyntheticRootName reports whether name is a synthetic entry directly under
// the mount root.
func isSyntheticRootName(name string) bool {
	return name == statusDirName || name == rootReadmeName || name == rootAgentsName
}

// isSyntheticFilePath reports whether p names one of the synthetic read-only
// files exposed at the mount root or under .status/.
func isSyntheticFilePath(p upspin.PathName) bool {
	switch p {
	case rootReadmeName, rootAgentsName, statusDaemonPath, statusUsersPath, statusCachePath:
		return true
	}
	return false
}

// isSyntheticPath reports whether p names any synthetic directory or file.
func isSyntheticPath(p upspin.PathName) bool {
	return p == statusDirName || isSyntheticFilePath(p)
}

// setRuntimeInfo records daemon runtime metadata exposed in .status/daemon.
func (f *upspinFS) setRuntimeInfo(supervised bool, hangTimeout time.Duration, fuseControlPath string) {
	f.Lock()
	f.supervised = supervised
	f.hangTimeout = hangTimeout
	f.fuseControlPath = fuseControlPath
	f.Unlock()
}

// syntheticNode returns (creating if needed) the cached synthetic node for p.
func (f *upspinFS) syntheticNode(p upspin.PathName) *node {
	f.Lock()
	defer f.Unlock()
	if n, ok := f.syntheticNodes[p]; ok {
		return n
	}
	f.lastID++
	id := f.lastID
	now := f.startedAt
	if now.IsZero() {
		now = time.Now()
	}
	var nt nodeType
	var mode os.FileMode
	var nlink uint32
	if p == statusDirName {
		nt = statusDirNode
		mode = 0500 | os.ModeDir
		nlink = 2
	} else {
		nt = syntheticFileNode
		mode = 0400
		nlink = 1
	}
	n := &node{
		f:       f,
		t:       nt,
		id:      id,
		uname:   p,
		handles: make(map[*handle]bool),
		jpath:   string(p),
		jmode:   uint32(mode),
		jmapped: true,
		attr: fuse.Attr{
			Valid:     0,
			Inode:     uint64(id),
			Mode:      mode,
			Atime:     now,
			Ctime:     now,
			Mtime:     now,
			Crtime:    now,
			Uid:       uint32(f.uid),
			Gid:       uint32(f.gid),
			BlockSize: 4096,
			Nlink:     nlink,
		},
	}
	f.syntheticNodes[p] = n
	return n
}

func (f *upspinFS) cleanMountpoint() string {
	return filepath.Clean(f.mountpoint)
}

func (f *upspinFS) sortedUserDirs() []string {
	f.Lock()
	names := make([]string, 0, len(f.userDirs))
	for u := range f.userDirs {
		names = append(names, u)
	}
	f.Unlock()
	sort.Strings(names)
	return names
}

type userWatchSnapshot struct {
	user     string
	knownDir bool
	watching bool
	refs     int
}

func (f *upspinFS) userSnapshots() []userWatchSnapshot {
	known := make(map[string]bool)
	f.Lock()
	for u := range f.userDirs {
		known[u] = true
	}
	f.Unlock()

	watchedRefs := make(map[string]int)
	if f.watched != nil {
		f.watched.Lock()
		for u, d := range f.watched.m {
			watchedRefs[string(u)] = d.ref
		}
		f.watched.Unlock()
	}

	all := make(map[string]bool, len(known)+len(watchedRefs))
	for u := range known {
		all[u] = true
	}
	for u := range watchedRefs {
		all[u] = true
	}
	names := make([]string, 0, len(all))
	for u := range all {
		names = append(names, u)
	}
	sort.Strings(names)

	snaps := make([]userWatchSnapshot, 0, len(names))
	for _, u := range names {
		refs, watching := watchedRefs[u]
		snaps = append(snaps, userWatchSnapshot{
			user:     u,
			knownDir: known[u],
			watching: watching,
			refs:     refs,
		})
	}
	return snaps
}

func versionSingleLine() string {
	s := strings.TrimSpace(version.Version())
	if s == "" {
		return "devel"
	}
	parts := strings.Split(s, "\n")
	for i := range parts {
		parts[i] = strings.Join(strings.Fields(parts[i]), " ")
	}
	return strings.Join(parts, "; ")
}

func (f *upspinFS) renderDaemonStatus() []byte {
	f.Lock()
	supervised := f.supervised
	hangTimeout := f.hangTimeout
	fuseControlPath := f.fuseControlPath
	startedAt := f.startedAt
	cacheDir := f.cacheDir
	usersCount := len(f.userDirs)
	cachedNodes := len(f.nodeMap)
	f.Unlock()

	watchedRoots := 0
	if f.watched != nil {
		f.watched.Lock()
		watchedRoots = len(f.watched.m)
		f.watched.Unlock()
	}

	mode := "direct"
	if supervised {
		mode = "supervised"
	}
	if cacheDir == "" {
		cacheDir = "none"
	}
	cacheEP := "none"
	if ce := f.config.CacheEndpoint(); !ce.Unassigned() {
		cacheEP = ce.String()
	}

	var b strings.Builder
	fmt.Fprintf(&b, "daemon=%s\n", cmdName)
	fmt.Fprintf(&b, "version=%s\n", versionSingleLine())
	fmt.Fprintf(&b, "pid=%d\n", os.Getpid())
	fmt.Fprintf(&b, "mode=%s\n", mode)
	fmt.Fprintf(&b, "mountpoint=%s\n", f.cleanMountpoint())
	fmt.Fprintf(&b, "fuse_control_path=%s\n", fuseControlPath)
	fmt.Fprintf(&b, "cache_dir=%s\n", cacheDir)
	if !startedAt.IsZero() {
		fmt.Fprintf(&b, "started_at=%s\n", startedAt.UTC().Format(time.RFC3339))
		fmt.Fprintf(&b, "uptime=%s\n", time.Since(startedAt).Truncate(time.Second))
	}
	fmt.Fprintf(&b, "hang_timeout=%s\n", hangTimeout)
	fmt.Fprintf(&b, "user=%s\n", f.config.UserName())
	fmt.Fprintf(&b, "dir_endpoint=%s\n", f.config.DirEndpoint())
	fmt.Fprintf(&b, "store_endpoint=%s\n", f.config.StoreEndpoint())
	fmt.Fprintf(&b, "key_endpoint=%s\n", f.config.KeyEndpoint())
	fmt.Fprintf(&b, "cache_endpoint=%s\n", cacheEP)
	fmt.Fprintf(&b, "packing=%s\n", f.config.Packing())
	fmt.Fprintf(&b, "users_count=%d\n", usersCount)
	fmt.Fprintf(&b, "watched_roots=%d\n", watchedRoots)
	fmt.Fprintf(&b, "cached_nodes=%d\n", cachedNodes)
	return []byte(b.String())
}

func (f *upspinFS) renderUsersStatus() []byte {
	var b strings.Builder
	b.WriteString("user\tknown_dir\twatching\trefs\n")
	for _, s := range f.userSnapshots() {
		fmt.Fprintf(&b, "%s\t%t\t%t\t%d\n", s.user, s.knownDir, s.watching, s.refs)
	}
	return []byte(b.String())
}

func (f *upspinFS) renderCacheStatus() []byte {
	f.Lock()
	cacheDir := f.cacheDir
	cachedNodes := len(f.nodeMap)
	enoentEntries := len(f.enoentMap)
	f.Unlock()

	var lruEntries int
	var lruBytes, lruMaxBytes int64
	if f.cache != nil {
		f.cache.Lock()
		if f.cache.lru != nil {
			lruEntries = f.cache.lru.Len()
		}
		lruBytes = f.cache.lruBytes
		lruMaxBytes = f.cache.lruMaxBytes
		f.cache.Unlock()
	}

	if cacheDir == "" {
		cacheDir = "none"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "cache_dir=%s\n", cacheDir)
	fmt.Fprintf(&b, "lru_entries=%d\n", lruEntries)
	fmt.Fprintf(&b, "lru_bytes=%d\n", lruBytes)
	fmt.Fprintf(&b, "lru_max_bytes=%d\n", lruMaxBytes)
	fmt.Fprintf(&b, "cached_nodes=%d\n", cachedNodes)
	fmt.Fprintf(&b, "enoent_entries=%d\n", enoentEntries)
	return []byte(b.String())
}

func (f *upspinFS) renderRootReadme() []byte {
	var b strings.Builder
	b.WriteString("# Upspin FUSE Mount\n\n")
	fmt.Fprintf(&b, "This directory is served by `upspinfs` as Upspin user `%s`.\n", f.config.UserName())
	b.WriteString("Each Upspin user's directory tree appears as a top-level subdirectory named after that user (for example `<user@domain>/`).\n")
	b.WriteString("User directories are resolved on demand when accessed; they may not appear in a root directory listing until first visited.\n\n")

	b.WriteString("## Layout\n\n")
	b.WriteString("- `<user@domain>/`: Upspin directory tree for that user.\n")
	b.WriteString("- `.status/`: read-only live status files generated from memory without network requests:\n")
	b.WriteString("  - `.status/daemon`: daemon version, PID, mode, mount point, FUSE control path, endpoints, and uptime.\n")
	b.WriteString("  - `.status/users`: tab-separated summary of known and watched Upspin user trees.\n")
	b.WriteString("  - `.status/cache`: local encrypted file cache and node-table metrics.\n")
	b.WriteString("- `README.md`: this overview of the mount point.\n")
	b.WriteString("- `AGENTS.md`: instructions for AI coding assistants accessing this mount.\n\n")

	b.WriteString("## Known user directories\n\n")
	users := f.sortedUserDirs()
	if len(users) == 0 {
		fmt.Fprintf(&b, "No user directories have been accessed yet. Start at `%s/`.\n", f.config.UserName())
	} else {
		for _, u := range users {
			fmt.Fprintf(&b, "- `%s/`\n", u)
		}
	}

	b.WriteString("\n## Status inspection\n\n")
	b.WriteString("Read `.status/daemon`, `.status/users`, or `.status/cache` to inspect daemon health, endpoints, and cache usage.\n")
	b.WriteString("Status files are generated from memory and do not trigger network requests.\n")
	return []byte(b.String())
}

func (f *upspinFS) renderRootAgents() []byte {
	var b strings.Builder
	b.WriteString("# Instructions for AI Agents\n\n")
	fmt.Fprintf(&b, "This directory is a live FUSE mount backed by Upspin via `upspinfs` (configured user: `%s`).\n", f.config.UserName())
	b.WriteString("Read `.status/daemon` and `.status/users` first to inspect daemon status, configured endpoints, and active user trees.\n\n")

	b.WriteString("## Directory layout\n\n")
	b.WriteString("- Top-level `<user@domain>/` directories hold each Upspin user's tree.\n")
	b.WriteString("  User directories are resolved on demand: access `<user@domain>/` directly even if it does not yet appear in a root listing.\n")
	users := f.sortedUserDirs()
	if len(users) > 0 {
		b.WriteString("- Currently known user directories:\n")
		for _, u := range users {
			fmt.Fprintf(&b, "  - `%s/`\n", u)
		}
	}
	b.WriteString("- `.status/daemon` reports daemon PID, version, uptime, supervision mode, mount point, `fuse_control_path`, and endpoints.\n")
	b.WriteString("- `.status/users` summarizes known and watched user directories.\n")
	b.WriteString("- `.status/cache` reports local cache usage and node counts.\n")
	b.WriteString("- Root synthetic entries (`README.md`, `AGENTS.md`, `.status/`) are read-only and cannot be modified.\n\n")

	b.WriteString("## Working efficiently on this mount\n\n")
	fmt.Fprintf(&b, "- Target a specific user subdirectory (such as `%s/`) instead of scanning the mount root.\n", f.config.UserName())
	b.WriteString("- Avoid unbounded recursive crawls such as `find .` or `grep -r` over an entire user root.\n")
	b.WriteString("  Uncached directories require remote Upspin DirServer RPCs.\n")
	b.WriteString("- File writes are buffered in the local encrypted cache and written back to the Upspin store and directory server on `flush` and `close`.\n")
	b.WriteString("- Hard links are not supported; symlinks must stay within the Upspin mount.\n")
	return []byte(b.String())
}

// syntheticContent returns the dynamically generated UTF-8 content for a
// synthetic file path, and whether the path is recognized.
func (f *upspinFS) syntheticContent(p upspin.PathName) ([]byte, bool) {
	switch p {
	case rootReadmeName:
		return f.renderRootReadme(), true
	case rootAgentsName:
		return f.renderRootAgents(), true
	case statusDaemonPath:
		return f.renderDaemonStatus(), true
	case statusUsersPath:
		return f.renderUsersStatus(), true
	case statusCachePath:
		return f.renderCacheStatus(), true
	default:
		return nil, false
	}
}

// statusDirDirents returns the fixed directory entries inside .status/.
func (f *upspinFS) statusDirDirents() []fuse.Dirent {
	return []fuse.Dirent{
		{Inode: uint64(f.syntheticNode(statusDaemonPath).id), Type: fuse.DT_File, Name: statusDaemonName},
		{Inode: uint64(f.syntheticNode(statusUsersPath).id), Type: fuse.DT_File, Name: statusUsersName},
		{Inode: uint64(f.syntheticNode(statusCachePath).id), Type: fuse.DT_File, Name: statusCacheName},
	}
}

// rootDirents returns the directory entries for the mount root: .status/,
// README.md, AGENTS.md, and all known user directories in sorted order.
func (f *upspinFS) rootDirents() []fuse.Dirent {
	users := f.sortedUserDirs()
	entries := make([]fuse.Dirent, 0, len(users)+3)
	entries = append(entries,
		fuse.Dirent{Inode: uint64(f.syntheticNode(statusDirName).id), Type: fuse.DT_Dir, Name: statusDirName},
		fuse.Dirent{Inode: uint64(f.syntheticNode(rootReadmeName).id), Type: fuse.DT_File, Name: rootReadmeName},
		fuse.Dirent{Inode: uint64(f.syntheticNode(rootAgentsName).id), Type: fuse.DT_File, Name: rootAgentsName},
	)
	for _, u := range users {
		entries = append(entries, fuse.Dirent{Type: fuse.DT_Dir, Name: u})
	}
	return entries
}
