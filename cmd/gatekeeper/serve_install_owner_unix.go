//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

// setMode sets f's permission bits through its descriptor.
func setMode(f *os.File, mode os.FileMode) error { return f.Chmod(mode) }

// keepOwner gives f the owner of the file it replaces, through its descriptor.
// The comparison is with what f actually got, not with the process's ids: in a
// setgid directory a new file takes the directory's group. A file that already
// matches is not chowned, so a user without that right is not refused.
func keepOwner(f *os.File, replaced os.FileInfo) error {
	st, ok := replaced.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if have, ok := fi.Sys().(*syscall.Stat_t); ok && have.Uid == st.Uid && have.Gid == st.Gid {
		return nil
	}
	if err := f.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return fmt.Errorf("keep owner %d:%d: %w", st.Uid, st.Gid, err)
	}
	return nil
}
