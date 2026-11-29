//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// serve resolves its spawn root from identity.spawn_root, then the service
// manager's STATE_DIRECTORY, then <socket dir>/spawn, logs the root and its
// source, and warns once, without refusing, when the root is volatile. The rows
// start the real serve with the service manager's variables set in the process
// environment.
func TestServeSpawnRootResolutionAndVolatileWarning(t *testing.T) {
	for _, tc := range []struct {
		name        string
		config      bool   // identity.spawn_root is set to <dir>/configured
		state       string // STATE_DIRECTORY; "<dir>" is replaced by the deployment directory
		runtime     string // RUNTIME_DIRECTORY, same replacement
		wantRoot    string // relative to the deployment directory
		wantSource  string
		wantWarning bool
	}{
		{name: "config wins over STATE_DIRECTORY", config: true, state: "<dir>/state", wantRoot: "configured", wantSource: "config (identity.spawn_root)"},
		{name: "STATE_DIRECTORY is the default", state: "<dir>/state", wantRoot: "state/spawn", wantSource: "STATE_DIRECTORY"},
		{name: "only the first STATE_DIRECTORY entry counts", state: "<dir>/state:/elsewhere", wantRoot: "state/spawn", wantSource: "STATE_DIRECTORY"},
		{name: "neither is the socket directory default", wantRoot: "spawn", wantSource: "socket-dir default"},
		{name: "relative STATE_DIRECTORY is ignored and named", state: "state", wantRoot: "spawn", wantSource: "STATE_DIRECTORY entry \"state\" ignored: not absolute"},
		{name: "root inside the RuntimeDirectory warns once and still starts", runtime: "<dir>", wantRoot: "spawn", wantSource: "socket-dir default", wantWarning: true},
		{name: "state root outside the RuntimeDirectory does not warn", state: "<dir>/state", runtime: "<dir>/run", wantRoot: "state/spawn", wantSource: "STATE_DIRECTORY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, key, defs := identityDeployment(t)
			sub := func(s string) string { return strings.ReplaceAll(s, "<dir>", dir) }
			if err := os.Mkdir(filepath.Join(dir, "state"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("STATE_DIRECTORY", sub(tc.state))
			t.Setenv("RUNTIME_DIRECTORY", sub(tc.runtime))
			if !tc.wantWarning {
				// A temporary directory on a tmpfs host is volatile by statfs, which no
				// row here can tell apart from the root under test.
				if v, _ := identity.SpawnRootVolatile(dir, func(string) string { return "" }); v {
					t.Skip("the temporary directory is on a tmpfs or ramfs")
				}
			}
			body := "identity:\n  key_path: " + key + "\n  definitions_dir: " + defs + "\n"
			if tc.config {
				body += "  spawn_root: " + filepath.Join(dir, "configured") + "\n"
			}
			sock := filepath.Join(dir, "id.sock")
			logs := &syncBuffer{}
			startServeWith(t, []string{"--config", writeConfig(t, dir, body), "--socket", sock}, sock, logs)

			root := filepath.Join(dir, tc.wantRoot)
			text := waitForLog(t, logs, "identity: serving")
			if want := "identity: spawn root " + root + " (source: "; !strings.Contains(text, want) || !strings.Contains(text, tc.wantSource) {
				t.Fatalf("the log does not name root %s and source %q:\n%s", root, tc.wantSource, text)
			}
			if got := strings.Count(text, "WARNING"); (got == 1) != tc.wantWarning || got > 1 {
				t.Fatalf("%d warnings, want warning %v:\n%s", got, tc.wantWarning, text)
			}
			if tc.wantWarning {
				for _, want := range []string{root, "RuntimeDirectory", "identity.spawn_root", "StateDirectory="} {
					if !strings.Contains(text, want) {
						t.Fatalf("the warning lacks %q:\n%s", want, text)
					}
				}
			}
			// The root passes the unchanged trust checks and holds the delivery directories.
			issued, err := identity.Client{Socket: sock}.IssueSession(identity.SessionRequest{Definition: "example-builder"})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(issued.Dir, root+string(filepath.Separator)) {
				t.Fatalf("delivery directory %s is not under %s", issued.Dir, root)
			}
		})
	}
}
