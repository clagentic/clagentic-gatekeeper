//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

// setMode sets f's permission bits through its descriptor.
func setMode(f *os.File, mode os.FileMode) error { return f.Chmod(mode) }

// keepOwner gives f the owner of the file it replaces, through its descriptor. A
// file already owned by the process needs no chown.
func keepOwner(f *os.File, replaced os.FileInfo) error {
	st, ok := replaced.Sys().(*syscall.Stat_t)
	if !ok || (int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid()) {
		return nil
	}
	if err := f.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return fmt.Errorf("keep owner %d:%d: %w", st.Uid, st.Gid, err)
	}
	return nil
}
