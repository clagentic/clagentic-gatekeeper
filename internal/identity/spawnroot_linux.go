//go:build linux

package identity

import "syscall"

// Filesystem magic numbers from statfs(2).
const (
	magicTmpfs = 0x01021994
	magicRamfs = 0x858458f6
)

// statfsType is the filesystem type of path; a variable so a test can stand in
// for a host whose temporary directory is itself a tmpfs.
var statfsType = func(path string) (uint32, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint32(st.Type), nil
}

func volatileFilesystem(path string) (string, bool) {
	t, err := statfsType(path)
	if err != nil {
		return "", false
	}
	switch t {
	case magicTmpfs:
		return "tmpfs", true
	case magicRamfs:
		return "ramfs", true
	}
	return "", false
}
