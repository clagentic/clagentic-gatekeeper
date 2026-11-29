//go:build linux

package identity

import (
	"strings"
	"testing"
)

func envOf(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }

func TestResolveSpawnRootOrder(t *testing.T) {
	for _, tc := range []struct {
		name         string
		configured   string
		env          map[string]string
		wantRoot     string
		wantSource   string
		wantContains string
	}{
		{"configured wins", "/srv/spawn", map[string]string{"STATE_DIRECTORY": "/var/lib/x"}, "/srv/spawn", SpawnRootFromConfig, ""},
		{"first STATE_DIRECTORY entry", "", map[string]string{"STATE_DIRECTORY": "/var/lib/x:/var/lib/y"}, "/var/lib/x/spawn", SpawnRootFromState, ""},
		{"socket dir default", "", nil, "/run/gk/spawn", SpawnRootFromSocketDir, ""},
		{"relative STATE_DIRECTORY is passed over and named", "", map[string]string{"STATE_DIRECTORY": "rel"}, "/run/gk/spawn", "", `entry "rel" ignored: not absolute`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, source := ResolveSpawnRoot(tc.configured, "/run/gk/identity.sock", envOf(tc.env))
			if root != tc.wantRoot || (tc.wantSource != "" && source != tc.wantSource) || !strings.Contains(source, tc.wantContains) {
				t.Fatalf("root %q source %q, want %q and %q%q", root, source, tc.wantRoot, tc.wantSource, tc.wantContains)
			}
		})
	}
}

func TestSpawnRootVolatile(t *testing.T) {
	realStatfs := statfsType
	t.Cleanup(func() { statfsType = realStatfs })
	for _, tc := range []struct {
		name     string
		root     string
		env      map[string]string
		fsType   uint32
		want     bool
		wantWhy  string
		wantNote string
	}{
		{"inside a RuntimeDirectory entry", "/run/gk/spawn", map[string]string{"RUNTIME_DIRECTORY": "/run/other:/run/gk"}, 0, true, "RuntimeDirectory /run/gk", ""},
		{"a sibling of the RuntimeDirectory is not inside it", "/run/gk-state/spawn", map[string]string{"RUNTIME_DIRECTORY": "/run/gk"}, 0, false, "", ""},
		{"relative RuntimeDirectory entry is ignored", "/run/gk/spawn", map[string]string{"RUNTIME_DIRECTORY": "gk"}, 0, false, "", ""},
		{"tmpfs by statfs", "/dev/shm/spawn", nil, magicTmpfs, true, "tmpfs", ""},
		{"ramfs by statfs", "/dev/shm/spawn", nil, magicRamfs, true, "ramfs", ""},
		{"a disk filesystem is persistent", "/var/lib/gk/spawn", nil, 0xef53, false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statfsType = func(string) (uint32, error) { return tc.fsType, nil }
			got, why := SpawnRootVolatile(tc.root, envOf(tc.env))
			if got != tc.want || !strings.Contains(why, tc.wantWhy) {
				t.Fatalf("volatile %v (%q), want %v containing %q", got, why, tc.want, tc.wantWhy)
			}
		})
	}
}
