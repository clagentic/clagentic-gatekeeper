package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Where a resolved spawn root came from, for the line serve and serve-restart print.
const (
	SpawnRootFromConfig    = "config (identity.spawn_root)"
	SpawnRootFromState     = "STATE_DIRECTORY"
	SpawnRootFromSocketDir = "socket-dir default"
)

// firstEnvEntry is the first entry of a colon-separated service-manager
// directory variable, or "".
func firstEnvEntry(getenv func(string) string, name string) string {
	entry, _, _ := strings.Cut(getenv(name), ":")
	return entry
}

// ResolveSpawnRoot is the one place the spawn root is chosen, for serve and for
// serve-restart reading a running serve's environment: the configured
// identity.spawn_root; else the first STATE_DIRECTORY entry joined with "spawn"
// (only an absolute entry counts); else <socket dir>/spawn. getenv nil reads the
// process environment. The source names where the root came from, and why a
// STATE_DIRECTORY entry was passed over.
func ResolveSpawnRoot(configured, socketPath string, getenv func(string) string) (root, source string) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if configured != "" {
		return configured, SpawnRootFromConfig
	}
	source = SpawnRootFromSocketDir
	if entry := firstEnvEntry(getenv, "STATE_DIRECTORY"); entry != "" {
		if filepath.IsAbs(entry) {
			return filepath.Join(entry, "spawn"), SpawnRootFromState
		}
		source = fmt.Sprintf("%s (STATE_DIRECTORY entry %q ignored: not absolute)", SpawnRootFromSocketDir, entry)
	}
	return filepath.Join(filepath.Dir(socketPath), "spawn"), source
}

// SpawnRootVolatile reports whether root is removed when the unit stops or the
// host restarts: inside an absolute RUNTIME_DIRECTORY entry, or on a tmpfs or
// ramfs by statfs of the nearest existing directory on its path. No path is
// hardcoded. A filesystem that cannot be read is not reported volatile. getenv
// nil reads the process environment.
func SpawnRootVolatile(root string, getenv func(string) string) (bool, string) {
	if getenv == nil {
		getenv = os.Getenv
	}
	root = filepath.Clean(root)
	for _, entry := range strings.Split(getenv("RUNTIME_DIRECTORY"), ":") {
		if entry == "" || !filepath.IsAbs(entry) {
			continue
		}
		rel, err := filepath.Rel(filepath.Clean(entry), root)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true, fmt.Sprintf("it is inside the RuntimeDirectory %s, which the service manager removes on every stop", entry)
		}
	}
	probe := root
	for {
		if _, err := os.Lstat(probe); err == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return false, ""
		}
		probe = parent
	}
	if name, ok := volatileFilesystem(probe); ok {
		return true, fmt.Sprintf("it is on a %s filesystem, which is emptied when the host restarts", name)
	}
	return false, ""
}
