//go:build !unix

package main

import "os"

// keepOwner has nothing to do where files have no uid and gid.
func keepOwner(string, os.FileInfo) error { return nil }
