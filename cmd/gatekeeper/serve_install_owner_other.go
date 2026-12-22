//go:build !unix

package main

import "os"

// setMode sets f's mode through its descriptor. A writable mode is what a new
// file already has where only the read-only bit is kept, and not every platform
// here can set a mode on a descriptor, so only a read-only mode is applied.
func setMode(f *os.File, mode os.FileMode) error {
	if mode&0o200 != 0 {
		return nil
	}
	return f.Chmod(mode)
}

// keepOwner has nothing to do where files have no uid and gid.
func keepOwner(*os.File, os.FileInfo) error { return nil }
