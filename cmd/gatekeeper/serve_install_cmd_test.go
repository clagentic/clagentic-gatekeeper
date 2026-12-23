package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/docs/examples"
	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// fakeInstallHost scripts the service manager and records every call, so a row
// can assert exactly one daemon-reload and nothing else. File writes are real,
// in the test's temp directory.
type fakeInstallHost struct {
	show      map[string]string
	showErr   error
	failWrite string // WriteAtomic of this path fails
	calls     []string
	now       time.Time
}

func (f *fakeInstallHost) Show(string, ...string) (map[string]string, error) {
	f.calls = append(f.calls, "show")
	return f.show, f.showErr
}
func (f *fakeInstallHost) DaemonReload() error {
	f.calls = append(f.calls, "daemon-reload")
	return nil
}
func (f *fakeInstallHost) WriteAtomic(path string, data []byte, mode os.FileMode) error {
	if path == f.failWrite {
		return errors.New("disk full")
	}
	return osInstallHost{}.WriteAtomic(path, data, mode)
}
func (f *fakeInstallHost) Now() time.Time { return f.now }

func (f *fakeInstallHost) reloads() int {
	n := 0
	for _, c := range f.calls {
		if c == "daemon-reload" {
			n++
		}
	}
	return n
}

type installFixture struct {
	dir, unitPath, cfgPath, dropPath string
	host                             *fakeInstallHost
	orig                             map[string]string // path to the bytes setup wrote
}

const fixtureBinary = "/opt/test/gatekeeper"

func newInstallFixture(t *testing.T) *installFixture {
	t.Helper()
	dir := t.TempDir()
	d := &installFixture{
		dir: dir, unitPath: filepath.Join(dir, "units", defaultServeUnit), cfgPath: filepath.Join(dir, "etc", "config.yaml"),
		orig: map[string]string{},
	}
	d.dropPath = filepath.Join(dir, "units", defaultServeUnit+".d", serveInstallDropInName)
	for _, p := range []string{d.unitPath, d.cfgPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	d.host = &fakeInstallHost{
		now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		show: map[string]string{
			"LoadState": "loaded", "FragmentPath": d.unitPath, "User": "gatekeeper", "Group": "gatekeeper",
			"RuntimeDirectory": "clagentic-gatekeeper",
		},
	}
	return d
}

func (d *installFixture) write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	d.orig[path] = content
}

func (d *installFixture) read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// managedOld is an installed unit serve-install wrote in an older release.
func (d *installFixture) managedOld(t *testing.T) string {
	body, err := renderServeUnit(unitValues{"gatekeeper", "gatekeeper", fixtureBinary, d.cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	return markedFile(body + "# an older release\n")
}

// edited is a hand-installed unit: no marker, no StateDirectory=.
func (d *installFixture) edited(t *testing.T, user, binary string) string {
	var keep []string
	for _, l := range strings.Split(examplesUnit(t), "\n") {
		if !strings.HasPrefix(l, "StateDirectory") {
			keep = append(keep, l)
		}
	}
	out := strings.Join(keep, "\n")
	out = strings.Replace(out, "User=gatekeeper", "User="+user, 1)
	out = strings.Replace(out, "Group=gatekeeper", "Group="+user, 1)
	return strings.Replace(out, "ExecStart=/usr/local/bin/gatekeeper serve --config /etc/clagentic/gatekeeper/config.yaml", "ExecStart="+binary+" serve --config "+d.cfgPath, 1)
}

func examplesUnit(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", "clagentic-gatekeeper.service"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const volatileConfig = `# a header comment
identity:
  key_path: /nonexistent/key.pem
  # kept: this comment belongs to jwks_path
  jwks_path: /var/lib/test/jwks.json
  spawn_root: /run/clagentic-gatekeeper/spawn
  session_ttl_seconds: 100
`

// legacyAttestationConfig names the three removed attestation keys next to a
// configured block that must survive; migratedAttestationConfig is what the
// migration leaves.
const legacyAttestationConfig = `# a header comment
identity:
  key_path: /nonexistent/key.pem
attestation:
  configured:
    type: env
    source: EXAMPLE_IDENTITY
  allow_os_user: true
  sidecar:
    dir: example-dir
    file_prefix: p-
    session_id_env: EXAMPLE_SESSION
  sidecars:
    - dir: example-dir
      file_prefix: s-
      session_id_env: EXAMPLE_SPAWN
roles: {}
`

const migratedAttestationConfig = `# a header comment
identity:
  key_path: /nonexistent/key.pem
attestation:
  configured:
    type: env
    source: EXAMPLE_IDENTITY
roles: {}
`

// link moves the file at path aside and puts a symlink to it there; with
// dangling the link's target does not exist.
func (d *installFixture) link(t *testing.T, path string, dangling bool) {
	t.Helper()
	target := path + ".real"
	if !dangling {
		if err := os.Rename(path, target); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// treeSnapshot is every path under dir with its bytes, directories as "" and
// symlinks as their target.
func treeSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			got[p] = ""
			return nil
		}
		if e.Type()&fs.ModeSymlink != 0 {
			target, lerr := os.Readlink(p)
			got[p] = "-> " + target
			return lerr
		}
		b, rerr := os.ReadFile(p)
		got[p] = string(b)
		return rerr
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// manifestOf is the one manifest a run wrote under the backups directory.
func manifestOf(t *testing.T, d *installFixture) string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(d.dir, "etc", serveInstallBackupsDir, "*", manifestName))
	if err != nil || len(m) != 1 {
		t.Fatalf("manifests = %v (err %v), want exactly one", m, err)
	}
	return m[0]
}

// wantMigrated asserts the spawn root migration's whole contract on the config.
func wantMigrated(t *testing.T, d *installFixture) {
	t.Helper()
	got := d.read(t, d.cfgPath)
	for _, want := range []string{"# a header comment", "# kept: this comment belongs to jwks_path", "jwks_path: /var/lib/test/jwks.json", "session_ttl_seconds: 100"} {
		if !strings.Contains(got, want) {
			t.Errorf("config lost %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "spawn_root") {
		t.Errorf("config still has spawn_root:\n%s", got)
	}
	st, err := os.Stat(d.cfgPath)
	if err != nil {
		t.Fatalf("stat migrated config: %v", err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Errorf("config mode = %v, want 0640", st.Mode().Perm())
	}
	cfg, err := loadConfig(d.cfgPath, os.Stderr)
	if err != nil {
		t.Fatalf("migrated config does not load: %v", err)
	}
	root, source := identity.ResolveSpawnRoot(cfg.Identity.SpawnRoot, "/run/clagentic-gatekeeper/identity.sock", func(k string) string {
		if k == "STATE_DIRECTORY" {
			return "/var/lib/clagentic-gatekeeper"
		}
		return ""
	})
	if source != identity.SpawnRootFromState || root != "/var/lib/clagentic-gatekeeper/spawn" {
		t.Errorf("spawn root = %s (source %s), want the STATE_DIRECTORY one", root, source)
	}
	if len(treeSnapshot(t, filepath.Join(d.dir, "etc", serveInstallBackupsDir))) < 3 {
		t.Error("no backup of the config")
	}
}

func TestServeInstall(t *testing.T) {
	cfgArgs := func(d *installFixture) []string { return []string{"--binary", fixtureBinary} }
	cases := []struct {
		name    string
		setup   func(t *testing.T, d *installFixture)
		args    func(d *installFixture) []string
		again   bool // run twice; check the second run
		wantErr string
		check   func(t *testing.T, d *installFixture, out string)
		// untouched: nothing under the fixture changes and nothing is reloaded.
		untouched bool
	}{
		{
			name: "AC1 managed unit is rewritten, one reload, diff and revert command printed",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
			},
			args: cfgArgs,
			check: func(t *testing.T, d *installFixture, out string) {
				got := d.read(t, d.unitPath)
				if !isManaged(got) || got == d.orig[d.unitPath] || strings.Contains(got, "an older release") {
					t.Errorf("unit not rewritten from the template:\n%s", got)
				}
				if fmt.Sprint(d.host.calls) != "[show daemon-reload]" {
					t.Errorf("service manager calls = %v, want one show and one daemon-reload", d.host.calls)
				}
				for _, want := range []string{"-# an older release", "backup: ", "revert: " + fixtureBinary + " serve-revert --manifest "} {
					if !strings.Contains(out, want) {
						t.Errorf("output lacks %q:\n%s", want, out)
					}
				}
				wantMigrated(t, d)
			},
		},
		{
			name: "AC2 edited unit is left, drop-in carries StateDirectory",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.edited(t, "gatekeeper", fixtureBinary), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
			},
			args: cfgArgs,
			check: func(t *testing.T, d *installFixture, out string) {
				if got := d.read(t, d.unitPath); got != d.orig[d.unitPath] {
					t.Errorf("base unit changed:\n%s", got)
				}
				drop := d.read(t, d.dropPath)
				if !isManaged(drop) || !strings.Contains(drop, "StateDirectory=clagentic-gatekeeper\n") || !strings.Contains(drop, "StateDirectoryMode=0755\n") {
					t.Errorf("drop-in = %q", drop)
				}
				if !strings.Contains(out, "locally edited") || d.host.reloads() != 1 {
					t.Errorf("reloads %d, output:\n%s", d.host.reloads(), out)
				}
				if m := d.read(t, manifestOf(t, d)); !strings.Contains(m, `"created": true`) {
					t.Errorf("manifest does not record the created drop-in:\n%s", m)
				}
				wantMigrated(t, d)
			},
		},
		{
			name: "AC3 --force replaces an edited unit and keeps its user, binary and config",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.edited(t, "svc", "/opt/other/gk"), 0o644)
				d.host.show["User"], d.host.show["Group"] = "svc", "svc"
				d.write(t, d.cfgPath, "identity:\n  key_path: /nonexistent/key.pem\n", 0o640)
			},
			args: func(*installFixture) []string { return []string{"--force"} },
			check: func(t *testing.T, d *installFixture, out string) {
				got := d.read(t, d.unitPath)
				for _, want := range []string{"User=svc\n", "Group=svc\n", "ExecStart=/opt/other/gk serve --config " + d.cfgPath + "\n", "StateDirectory=clagentic-gatekeeper\n"} {
					if !strings.Contains(got, want) {
						t.Errorf("unit lacks %q:\n%s", want, got)
					}
				}
				if !isManaged(got) {
					t.Error("forced unit carries no valid marker")
				}
				if _, err := os.Stat(d.dropPath); err == nil {
					t.Error("a drop-in was written beside a forced unit")
				}
			},
		},
		{
			name: "AC5 persistent spawn_root: config byte-for-byte unchanged, reason printed",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, strings.Replace(volatileConfig, "/run/clagentic-gatekeeper/spawn", "/nonexistent-root/gk/spawn", 1), 0o640)
			},
			args: cfgArgs,
			check: func(t *testing.T, d *installFixture, out string) {
				if d.read(t, d.cfgPath) != d.orig[d.cfgPath] || !strings.Contains(out, "migration spawn-root-volatile: not applied: identity.spawn_root /nonexistent-root/gk/spawn is persistent") {
					t.Errorf("config changed or reason missing:\n%s", out)
				}
			},
		},
		{
			name: "AC5 volatile spawn_root but no StateDirectory after the run: unchanged, reason printed",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.edited(t, "gatekeeper", fixtureBinary), 0o644)
				d.write(t, d.dropPath, "[Service]\n# hand-edited\n", 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
			},
			args: cfgArgs,
			check: func(t *testing.T, d *installFixture, out string) {
				if d.read(t, d.cfgPath) != d.orig[d.cfgPath] || !strings.Contains(out, "the unit has no StateDirectory=") || d.host.reloads() != 0 {
					t.Errorf("config changed, reason missing or reload ran:\n%s", out)
				}
			},
		},
		{
			name: "AC6 dry-run prints diffs and writes nothing",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
			},
			args: func(d *installFixture) []string { return []string{"--binary", fixtureBinary, "--dry-run"} },
			check: func(t *testing.T, d *installFixture, out string) {
				for _, want := range []string{"unit " + d.unitPath + ": would be replaced", "config " + d.cfgPath + ": would be replaced", "-  spawn_root: /run/clagentic-gatekeeper/spawn", "+++ b"} {
					if !strings.Contains(out, want) {
						t.Errorf("output lacks %q:\n%s", want, out)
					}
				}
				if fmt.Sprint(d.host.calls) != "[show]" {
					t.Errorf("calls = %v, want only show", d.host.calls)
				}
				for p, want := range d.orig {
					if d.read(t, p) != want {
						t.Errorf("%s was written", p)
					}
				}
				if _, err := os.Stat(filepath.Join(d.dir, "etc", serveInstallBackupsDir)); err == nil {
					t.Error("a backup directory was created")
				}
			},
		},
		{
			name: "AC8 managed unit: a second run writes nothing",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
			},
			args:  cfgArgs,
			again: true,
			check: func(t *testing.T, d *installFixture, out string) {
				if fmt.Sprint(d.host.calls) != "[show]" || !strings.Contains(out, "unit "+d.unitPath+": up to date") || !strings.Contains(out, "config "+d.cfgPath+": up to date") || strings.Contains(out, "backup:") {
					t.Errorf("second run was not idempotent; calls %v:\n%s", d.host.calls, out)
				}
				if m, _ := filepath.Glob(filepath.Join(d.dir, "etc", serveInstallBackupsDir, "*")); len(m) != 1 {
					t.Errorf("backup directories = %v, want only the first run's", m)
				}
			},
		},
		{
			name: "AC8 edited unit: a second run writes nothing",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.edited(t, "gatekeeper", fixtureBinary), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
			},
			args:  cfgArgs,
			again: true,
			check: func(t *testing.T, d *installFixture, out string) {
				if fmt.Sprint(d.host.calls) != "[show]" || !strings.Contains(out, "dropin "+d.dropPath+": up to date") || strings.Contains(out, "backup:") {
					t.Errorf("second run was not idempotent; calls %v:\n%s", d.host.calls, out)
				}
			},
		},
		{
			name: "AC9 no systemctl: unit step skipped, exit 0, config still migrated from the unit file's facts",
			setup: func(t *testing.T, d *installFixture) {
				d.host.showErr = fmt.Errorf("run systemctl: %w", exec.ErrNotFound)
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
			},
			args: func(d *installFixture) []string {
				return []string{"--unit-dir", filepath.Dir(d.unitPath), "--config", d.cfgPath, "--backup-dir", filepath.Join(d.dir, "bk")}
			},
			check: func(t *testing.T, d *installFixture, out string) {
				if !strings.Contains(out, "systemctl: not found; unit step skipped") || d.read(t, d.unitPath) != d.orig[d.unitPath] || d.host.reloads() != 0 {
					t.Errorf("unit step not skipped:\n%s", out)
				}
				if strings.Contains(d.read(t, d.cfgPath), "spawn_root") {
					t.Error("config not migrated")
				}
			},
		},
		{
			name: "AC10 a failed write restores the earlier writes and reloads",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
				d.host.failWrite = d.cfgPath
			},
			args:    cfgArgs,
			wantErr: errServeInstallFailed.Error(),
			check: func(t *testing.T, d *installFixture, out string) {
				if d.read(t, d.unitPath) != d.orig[d.unitPath] || d.read(t, d.cfgPath) != d.orig[d.cfgPath] {
					t.Error("files not restored")
				}
				if fmt.Sprint(d.host.calls) != "[show daemon-reload]" || !strings.Contains(out, "write "+d.cfgPath+": disk full") {
					t.Errorf("calls %v, output:\n%s", d.host.calls, out)
				}
			},
		},
		{
			name: "a change only in the trailing newline prints a diff with the no-newline marker",
			setup: func(t *testing.T, d *installFixture) {
				body, err := renderServeUnit(unitValues{"gatekeeper", "gatekeeper", fixtureBinary, d.cfgPath})
				if err != nil {
					t.Fatal(err)
				}
				d.write(t, d.unitPath, markedFile(strings.TrimSuffix(body, "\n")), 0o644)
				d.write(t, d.cfgPath, "identity:\n  key_path: /nonexistent/key.pem\n", 0o640)
			},
			args: func(*installFixture) []string { return []string{"--binary", fixtureBinary, "--dry-run"} },
			check: func(t *testing.T, d *installFixture, out string) {
				if !strings.Contains(out, "would be replaced") || !strings.Contains(out, "\\ No newline at end of file") || !strings.Contains(out, "\n+WantedBy=multi-user.target\n") {
					t.Errorf("trailing-newline change not shown:\n%s", out)
				}
			},
		},
		{
			name: "a quoted ExecStart binary and config with spaces are read whole and kept",
			setup: func(t *testing.T, d *installFixture) {
				spaced := filepath.Join(d.dir, "etc dir", "config.yaml")
				d.write(t, spaced, "identity:\n  key_path: /nonexistent/key.pem\n", 0o640)
				body, err := renderServeUnit(unitValues{"gatekeeper", "gatekeeper", "/opt/my gk/gatekeeper", spaced})
				if err != nil {
					t.Fatal(err)
				}
				d.write(t, d.unitPath, markedFile(body+"# older\n"), 0o644)
			},
			args: func(*installFixture) []string { return nil },
			check: func(t *testing.T, d *installFixture, out string) {
				want := `ExecStart="/opt/my gk/gatekeeper" serve --config "` + filepath.Join(d.dir, "etc dir", "config.yaml") + `"`
				if got := d.read(t, d.unitPath); !strings.Contains(got, want+"\n") || !isManaged(got) {
					t.Errorf("unit lost the quoted words, want %s:\n%s", want, got)
				}
				if got := splitUnitArgs(`/a\sb "c d" 'e f'\ g`); fmt.Sprint(got) != "[/a b c d e f g]" {
					t.Errorf("splitUnitArgs = %q", got)
				}
			},
		},
		{
			name: "removed attestation keys are dropped, the rest is unchanged, the removal is reported and a second run writes nothing",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, legacyAttestationConfig, 0o640)
			},
			args: cfgArgs,
			check: func(t *testing.T, d *installFixture, out string) {
				if got := d.read(t, d.cfgPath); got != migratedAttestationConfig {
					t.Errorf("config after the migration:\n%s\nwant:\n%s", got, migratedAttestationConfig)
				}
				if !strings.Contains(out, "migration remove-legacy-attestation-keys: not applied: attestation carries no removed key") ||
					!strings.Contains(out, "config "+d.cfgPath+": up to date") || strings.Contains(out, "backup:") || fmt.Sprint(d.host.calls) != "[show]" {
					t.Errorf("second run was not idempotent; calls %v:\n%s", d.host.calls, out)
				}
				if _, err := loadConfig(d.cfgPath, os.Stderr); err != nil {
					t.Errorf("migrated config does not load: %v", err)
				}
			},
			again: true,
		},
		{
			name: "first run reports each removed attestation key",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, legacyAttestationConfig, 0o640)
			},
			args: cfgArgs,
			check: func(t *testing.T, d *installFixture, out string) {
				for _, want := range []string{"migration remove-legacy-attestation-keys: applied: removed attestation.sidecar, attestation.sidecars, attestation.allow_os_user", "config " + d.cfgPath + ": replaced"} {
					if !strings.Contains(out, want) {
						t.Errorf("output lacks %q:\n%s", want, out)
					}
				}
			},
		},
		{
			name: "fresh install needs its flags and writes a marked unit",
			setup: func(t *testing.T, d *installFixture) {
				d.host.show = map[string]string{"LoadState": "not-found"}
				d.write(t, d.cfgPath, "identity:\n  key_path: /nonexistent/key.pem\n", 0o640)
			},
			args: func(d *installFixture) []string {
				return []string{"--unit-dir", filepath.Dir(d.unitPath), "--binary", fixtureBinary, "--config", d.cfgPath, "--user", "u1", "--group", "g1"}
			},
			check: func(t *testing.T, d *installFixture, out string) {
				got := d.read(t, d.unitPath)
				if !isManaged(got) || !strings.Contains(got, "User=u1\n") || !strings.Contains(got, "Group=g1\n") || d.host.reloads() != 1 {
					t.Errorf("fresh unit wrong:\n%s", got)
				}
			},
		},
		{
			name:    "fresh install without flags is refused",
			setup:   func(t *testing.T, d *installFixture) { d.host.show = map[string]string{"LoadState": "not-found"} },
			args:    func(*installFixture) []string { return []string{"--binary", fixtureBinary} },
			wantErr: "a fresh install needs --unit-dir",
		},
		{
			name: "relative ExecStart config without WorkingDirectory is skipped, exit 0",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, strings.Replace(d.managedOld(t), "--config "+d.cfgPath, "--config rel.yaml", 1), 0o644)
				d.host.show["StateDirectory"] = "clagentic-gatekeeper"
			},
			args: func(*installFixture) []string { return nil },
			check: func(t *testing.T, d *installFixture, out string) {
				if !strings.Contains(out, "config: skipped: the unit's ExecStart names the relative config rel.yaml") {
					t.Errorf("output:\n%s", out)
				}
			},
		},
		{
			name: "a linked unit that would be replaced is refused",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
				d.link(t, d.unitPath, false)
			},
			args:      cfgArgs,
			wantErr:   defaultServeUnit + " is a symlink; nothing was written",
			untouched: true,
		},
		{
			name: "a linked config that needs a migration is refused under --dry-run",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
				d.link(t, d.cfgPath, false)
			},
			args:      func(*installFixture) []string { return []string{"--binary", fixtureBinary, "--dry-run"} },
			wantErr:   "config.yaml is a symlink; nothing was written",
			untouched: true,
		},
		{
			name: "a dangling config link is refused",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.link(t, d.cfgPath, true)
			},
			args:      cfgArgs,
			wantErr:   "config.yaml is a symlink; nothing was written",
			untouched: true,
		},
		{
			name: "--force does not replace a linked edited unit",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.edited(t, "gatekeeper", fixtureBinary), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
				d.link(t, d.unitPath, false)
			},
			args:      func(*installFixture) []string { return []string{"--force"} },
			wantErr:   defaultServeUnit + " is a symlink; nothing was written",
			untouched: true,
		},
		{
			name: "a dangling drop-in link is refused",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.edited(t, "gatekeeper", fixtureBinary), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
				d.link(t, d.dropPath, true)
			},
			args:      cfgArgs,
			wantErr:   serveInstallDropInName + " is a symlink; nothing was written",
			untouched: true,
		},
		{
			name:      "a dangling link as the loaded unit is refused as a link",
			setup:     func(t *testing.T, d *installFixture) { d.link(t, d.unitPath, true) },
			args:      cfgArgs,
			wantErr:   defaultServeUnit + " is a symlink; nothing was written",
			untouched: true,
		},
		{
			name: "a linked config that needs no migration is read through, exit 0",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, "identity:\n  key_path: /nonexistent/key.pem\n", 0o640)
				d.link(t, d.cfgPath, false)
			},
			args: cfgArgs,
			check: func(t *testing.T, d *installFixture, out string) {
				if fi, err := os.Lstat(d.cfgPath); err != nil || fi.Mode()&fs.ModeSymlink == 0 || !strings.Contains(out, "config "+d.cfgPath+": up to date") {
					t.Errorf("link lost or config not read (err %v):\n%s", err, out)
				}
			},
		},
		{
			name: "a backup that cannot be written leaves no backup directory and changes nothing",
			setup: func(t *testing.T, d *installFixture) {
				// A valid file name whose "<index>-<name>" backup name is too long.
				d.cfgPath = filepath.Join(filepath.Dir(d.cfgPath), strings.Repeat("c", 254))
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
			},
			args:    cfgArgs,
			wantErr: errServeInstallFailed.Error(),
			check: func(t *testing.T, d *installFixture, out string) {
				left, err := os.ReadDir(filepath.Join(d.dir, "etc", serveInstallBackupsDir))
				if err != nil || len(left) != 0 || !strings.Contains(out, "file name too long") {
					t.Errorf("backup directories left = %v (err %v):\n%s", left, err, out)
				}
				if d.read(t, d.unitPath) != d.orig[d.unitPath] || d.read(t, d.cfgPath) != d.orig[d.cfgPath] || d.host.reloads() != 0 {
					t.Error("a file was changed")
				}
			},
		},
		{
			name: "a backup directory that already existed is not removed",
			setup: func(t *testing.T, d *installFixture) {
				d.write(t, d.unitPath, d.managedOld(t), 0o644)
				d.write(t, d.cfgPath, volatileConfig, 0o640)
				d.write(t, filepath.Join(d.dir, "bk", "earlier"), "kept", 0o600)
			},
			args: func(d *installFixture) []string {
				return []string{"--binary", fixtureBinary, "--backup-dir", filepath.Join(d.dir, "bk")}
			},
			wantErr:   errServeInstallFailed.Error(),
			untouched: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newInstallFixture(t)
			if c.setup != nil {
				c.setup(t, d)
			}
			before := treeSnapshot(t, d.dir)
			run := func() (string, error) {
				var b bytes.Buffer
				err := runServeInstallWith(c.args(d), d.host, &b)
				return b.String(), err
			}
			out, err := run()
			if c.again {
				if err != nil {
					t.Fatalf("first run: %v\n%s", err, out)
				}
				d.host.calls = nil
				d.host.now = d.host.now.Add(time.Hour)
				out, err = run()
			}
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want %q\n%s", err, c.wantErr, out)
				}
			} else if err != nil {
				t.Fatalf("err = %v\n%s", err, out)
			}
			if c.untouched {
				if after := treeSnapshot(t, d.dir); !maps.Equal(before, after) {
					t.Errorf("files changed:\nbefore %v\nafter  %v", before, after)
				}
				if d.host.reloads() != 0 {
					t.Errorf("calls = %v, want no daemon-reload", d.host.calls)
				}
			}
			if c.check != nil {
				c.check(t, d, out)
			}
		})
	}
}

func TestServeRevert(t *testing.T) {
	// install runs serve-install first. managed starts from a unit serve-install
	// wrote (so the unit and the config are both replaced); relative names the
	// config and backup directory relative to a working directory the revert
	// does not run from.
	install := func(t *testing.T, managed, relative bool) (*installFixture, string) {
		d := newInstallFixture(t)
		if managed {
			d.write(t, d.unitPath, d.managedOld(t), 0o644)
		} else {
			d.write(t, d.unitPath, d.edited(t, "gatekeeper", fixtureBinary), 0o644)
		}
		d.write(t, d.cfgPath, volatileConfig, 0o640)
		args := []string{"--binary", fixtureBinary}
		manifest := filepath.Join(d.dir, "etc", serveInstallBackupsDir, d.host.now.Format(backupStamp), manifestName)
		if relative {
			prev, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chdir(d.dir); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chdir(prev) })
			args = append(args, "--config", filepath.Join("etc", "config.yaml"), "--backup-dir", "bk")
			manifest = filepath.Join(d.dir, "bk", manifestName)
		}
		if out, err := runServeInstallForTest(d, args...); err != nil {
			t.Fatalf("install: %v\n%s", err, out)
		}
		if relative {
			if err := os.Chdir(t.TempDir()); err != nil {
				t.Fatal(err)
			}
		}
		d.host.calls = nil
		return d, manifest
	}
	cases := []struct {
		name     string
		managed  bool
		relative bool
		prep     func(t *testing.T, d *installFixture)
		args     func(manifest string) []string
		wantErr  string
		check    func(t *testing.T, d *installFixture, out string)
	}{
		{
			name:     "a relative --config and --backup-dir leave an absolute manifest that reverts from another cwd",
			relative: true,
			args:     func(m string) []string { return []string{"--manifest", m} },
			check: func(t *testing.T, d *installFixture, out string) {
				if d.read(t, d.cfgPath) != d.orig[d.cfgPath] {
					t.Error("config not restored from another working directory")
				}
				var m installManifest
				raw := d.read(t, filepath.Join(d.dir, "bk", manifestName))
				if err := json.Unmarshal([]byte(raw), &m); err != nil {
					t.Fatal(err)
				}
				for _, e := range m.Entries {
					if !filepath.IsAbs(e.Path) || (e.Backup != "" && !filepath.IsAbs(e.Backup)) {
						t.Errorf("manifest entry has a relative path: %+v", e)
					}
				}
			},
		},
		{
			name:    "a failed restore still reloads after a unit file was restored, and names the path",
			managed: true,
			prep:    func(t *testing.T, d *installFixture) { d.host.failWrite = d.cfgPath },
			args:    func(m string) []string { return []string{"--manifest", m} },
			wantErr: "config.yaml: disk full",
			check: func(t *testing.T, d *installFixture, out string) {
				if d.read(t, d.unitPath) != d.orig[d.unitPath] || d.host.reloads() != 1 {
					t.Errorf("unit restored = %v, reloads = %d, want restored and 1", d.read(t, d.unitPath) == d.orig[d.unitPath], d.host.reloads())
				}
			},
		},
		{
			name: "AC7 restores replaced files, removes created ones, one reload",
			args: func(m string) []string { return []string{"--manifest", m} },
			check: func(t *testing.T, d *installFixture, out string) {
				if d.read(t, d.cfgPath) != d.orig[d.cfgPath] || d.read(t, d.unitPath) != d.orig[d.unitPath] {
					t.Error("replaced files not restored byte-for-byte")
				}
				if _, err := os.Stat(filepath.Dir(d.dropPath)); err == nil {
					t.Error("created drop-in and its directory remain")
				}
				if fmt.Sprint(d.host.calls) != "[daemon-reload]" {
					t.Errorf("calls = %v, want one daemon-reload", d.host.calls)
				}
			},
		},
		{
			name: "AC7 a target edited since the run is refused, nothing written",
			prep: func(t *testing.T, d *installFixture) {
				d.write(t, d.cfgPath, d.read(t, d.cfgPath)+"# edited later\n", 0o640)
			},
			args:    func(m string) []string { return []string{"--manifest", m} },
			wantErr: "refusing, nothing written",
			check: func(t *testing.T, d *installFixture, out string) {
				if _, err := os.Stat(d.dropPath); err != nil || !strings.Contains(d.read(t, d.cfgPath), "# edited later") || d.host.reloads() != 0 {
					t.Error("a refused revert wrote something")
				}
			},
		},
		{
			// The link reads as the installed bytes, so only the link check refuses.
			name:    "a target that became a symlink is refused, nothing written",
			prep:    func(t *testing.T, d *installFixture) { d.link(t, d.cfgPath, false) },
			args:    func(m string) []string { return []string{"--manifest", m} },
			wantErr: "config.yaml is a symlink; nothing was written",
			check:   wantRevertRefused,
		},
		{
			name:    "--force does not replace a dangling symlink",
			prep:    func(t *testing.T, d *installFixture) { d.link(t, d.cfgPath, true) },
			args:    func(m string) []string { return []string{"--manifest", m, "--force"} },
			wantErr: "config.yaml is a symlink; nothing was written",
			check:   wantRevertRefused,
		},
		{
			name: "AC7 --force reverts an edited target",
			prep: func(t *testing.T, d *installFixture) {
				d.write(t, d.cfgPath, d.read(t, d.cfgPath)+"# edited later\n", 0o640)
			},
			args: func(m string) []string { return []string{"--manifest", m, "--force"} },
			check: func(t *testing.T, d *installFixture, out string) {
				if d.read(t, d.cfgPath) != volatileConfig {
					t.Error("config not restored under --force")
				}
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, manifest := install(t, c.managed, c.relative)
			if c.prep != nil {
				c.prep(t, d)
			}
			var b bytes.Buffer
			err := runServeRevertWith(c.args(manifest), d.host, &b)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want %q", err, c.wantErr)
				}
			} else if err != nil {
				t.Fatalf("err = %v\n%s", err, b.String())
			}
			c.check(t, d, b.String())
		})
	}
}

// wantRevertRefused asserts that the link and the installed drop-in are still
// there and nothing was reloaded.
func wantRevertRefused(t *testing.T, d *installFixture, _ string) {
	t.Helper()
	fi, err := os.Lstat(d.cfgPath)
	if err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("the link is gone (err %v)", err)
	}
	if _, err := os.Stat(d.dropPath); err != nil || d.host.reloads() != 0 {
		t.Errorf("a refused revert wrote something (err %v, calls %v)", err, d.host.calls)
	}
}

func runServeInstallForTest(d *installFixture, args ...string) (string, error) {
	var b bytes.Buffer
	err := runServeInstallWith(args, d.host, &b)
	return b.String(), err
}

// The binary renders the unit from the same bytes the documentation links to.
func TestServeUnitTemplateIsTheDocsExample(t *testing.T) {
	if got, want := examplesUnit(t), examples.ServeUnit; got != want {
		t.Error("the embedded unit template differs from docs/examples/clagentic-gatekeeper.service")
	}
	if _, err := renderServeUnit(unitValues{"u", "g", "/b", "/c"}); err != nil {
		t.Errorf("template does not render: %v", err)
	}
}
