//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

// keepOwner gives the file at path the owner of the file it replaces. A file
// already owned by the process needs no chown.
func keepOwner(path string, replaced os.FileInfo) error {
	st, ok := replaced.Sys().(*syscall.Stat_t)
	if !ok || (int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid()) {
		return nil
	}
	if err := os.Chown(path, int(st.Uid), int(st.Gid)); err != nil {
		return fmt.Errorf("keep owner %d:%d: %w", st.Uid, st.Gid, err)
	}
	return nil
}
