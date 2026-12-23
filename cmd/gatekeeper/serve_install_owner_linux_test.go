package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func statOf(t *testing.T, path string) (os.FileInfo, *syscall.Stat_t) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi, fi.Sys().(*syscall.Stat_t)
}

// otherGroup is a group this user can give a file that is not its own, or -1.
func otherGroup(t *testing.T) int {
	t.Helper()
	if os.Geteuid() == 0 {
		return os.Getegid() + 1
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		if g != os.Getegid() {
			return g
		}
	}
	return -1
}

// A file with the process's own owner and group, replaced or backed up in a
// setgid directory of another group, keeps its owner, group and mode.
func TestWritersKeepOwnerInASetgidDirectory(t *testing.T) {
	gid := otherGroup(t)
	if gid < 0 {
		t.Skip("the test user has no second group to give a directory")
	}
	writers := map[string]func(path string, fi os.FileInfo) (written string, err error){
		"config replacement": func(path string, fi os.FileInfo) (string, error) {
			return path, atomicReplace(path, []byte("new"), fi)
		},
		"config backup": func(path string, fi os.FileInfo) (string, error) {
			return writeBackup(path, []byte("old"), fi)
		},
		"serve-install and serve-revert replacement": func(path string, _ os.FileInfo) (string, error) {
			return path, osInstallHost{}.WriteAtomic(path, []byte("new"), 0o600)
		},
	}
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "file")
			if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
			fi, want := statOf(t, path)
			if err := os.Chown(dir, -1, gid); err != nil {
				t.Skipf("cannot give a directory group %d: %v", gid, err)
			}
			if err := os.Chmod(dir, 0o700|os.ModeSetgid); err != nil {
				t.Fatal(err)
			}
			written, err := write(path, fi)
			if err != nil {
				t.Fatal(err)
			}
			got, st := statOf(t, written)
			if st.Uid != want.Uid || st.Gid != want.Gid || got.Mode().Perm() != 0o640 {
				t.Errorf("owner %d:%d mode %v, want %d:%d 0640", st.Uid, st.Gid, got.Mode().Perm(), want.Uid, want.Gid)
			}
		})
	}
}

// Every chown moves the change time, so an unmoved one shows there was none.
func TestKeepOwnerDoesNotChownAMatchingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, before := statOf(t, path)
	time.Sleep(50 * time.Millisecond)
	if err := keepOwner(f, fi); err != nil {
		t.Fatal(err)
	}
	if _, after := statOf(t, path); after.Ctim != before.Ctim {
		t.Error("a file that already has the owner and group was chowned")
	}
}
