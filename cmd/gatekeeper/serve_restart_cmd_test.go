package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeRestartHost scripts the service manager, socket, /proc and clock. calls
// records the order so a row can assert nothing ran between restart and wait.
type fakeRestartHost struct {
	load, active string
	stateErr     error
	pid          int
	socketAfter  int // SocketAnswers fails this many times first; -1 never answers
	versions     map[string]string
	calls        []string
	now          time.Time
	socketTries  int
	proc         map[string]string // "<pid>/<name>" to the file's bytes; name cwd is the link target
}

func (f *fakeRestartHost) UnitState(string) (string, string, error) {
	f.calls = append(f.calls, "state")
	return f.load, f.active, f.stateErr
}
func (f *fakeRestartHost) TryRestart(string) error {
	f.calls = append(f.calls, "try-restart")
	return nil
}
func (f *fakeRestartHost) MainPID(string) (int, error) {
	f.calls = append(f.calls, "mainpid")
	return f.pid, nil
}
func (f *fakeRestartHost) SocketAnswers(string) error {
	f.calls = append(f.calls, "socket")
	f.socketTries++
	if f.socketAfter < 0 || f.socketTries <= f.socketAfter {
		return errors.New("connection refused")
	}
	return nil
}
func (f *fakeRestartHost) Version(exe string) (buildVersion, error) {
	f.calls = append(f.calls, "version "+exe)
	c, ok := f.versions[exe]
	if !ok {
		return buildVersion{}, errors.New("no such image")
	}
	if c == "" {
		return buildVersion{CommitSource: commitSourceNone}, nil
	}
	return buildVersion{Commit: &c, CommitSource: commitSourceBuildFlag}, nil
}

// ReadProc and ProcCwd answer from proc and record no call: the call-order rows
// predate them and must not change.
func (f *fakeRestartHost) ReadProc(pid int, name string) ([]byte, error) {
	if v, ok := f.proc[strconv.Itoa(pid)+"/"+name]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("no such file or directory")
}
func (f *fakeRestartHost) ProcCwd(pid int) (string, error) {
	b, err := f.ReadProc(pid, "cwd")
	return string(b), err
}
func (f *fakeRestartHost) Now() time.Time        { return f.now }
func (f *fakeRestartHost) Sleep(d time.Duration) { f.now = f.now.Add(d) }

func TestServeRestart(t *testing.T) {
	const bin = "/opt/test/gatekeeper"
	const sha, other = "aaaaaaaa", "bbbbbbbb"
	active := func(f *fakeRestartHost) *fakeRestartHost {
		f.load, f.active = "loaded", "active"
		return f
	}
	running := func(f *fakeRestartHost, runCommit, installedCommit string) *fakeRestartHost {
		f.pid = 42
		f.versions = map[string]string{"/proc/42/exe": runCommit, bin: installedCommit}
		return active(f)
	}
	// The running serve's /proc files for the spawn root report: its environ, its
	// cmdline (the arguments after the executable, serve first), and its cwd.
	procFiles := func(environ, cwd string, args ...string) func(*testing.T, *fakeRestartHost) {
		return func(t *testing.T, f *fakeRestartHost) {
			f.proc = map[string]string{"42/cmdline": strings.Join(append([]string{"/usr/local/bin/gatekeeper", "serve"}, args...), "\x00") + "\x00"}
			if environ != "" {
				f.proc["42/environ"] = environ
			}
			if cwd != "" {
				f.proc["42/cwd"] = cwd
			}
		}
	}
	// withConfig writes a config naming identity lines into a new directory and
	// scripts the /proc files with extra arguments after --config, where cfgArg
	// turns the written path into what the cmdline carries.
	withConfig := func(environ, identityLines string, cfgArg func(dir string) []string, cwdIsDir bool, extra ...string) func(*testing.T, *fakeRestartHost) {
		return func(t *testing.T, f *fakeRestartHost) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "gk.yaml"), []byte("identity:\n  key_path: /nonexistent/key.pem\n"+identityLines), 0o600); err != nil {
				t.Fatal(err)
			}
			cwd := ""
			if cwdIsDir {
				cwd = dir
			}
			procFiles(environ, cwd, append(cfgArg(dir), extra...)...)(t, f)
		}
	}
	absConfig := func(dir string) []string { return []string{"--config", filepath.Join(dir, "gk.yaml")} }
	cases := []struct {
		name     string
		host     *fakeRestartHost
		setup    func(t *testing.T, f *fakeRestartHost) // scripts per-row files before the run
		args     []string
		noBinary bool
		wantErr  bool
		wantOut  []string
		wantNot  []string
		wantCall string // exact call order, space separated
	}{
		{
			name:     "not installed",
			host:     &fakeRestartHost{load: "not-found", active: "inactive"},
			wantOut:  []string{"not installed"},
			wantCall: "state",
		},
		{
			name:     "systemctl not found",
			host:     &fakeRestartHost{stateErr: &exec.Error{Name: "systemctl", Err: exec.ErrNotFound}},
			wantOut:  []string{"systemctl: not found; unit not restarted"},
			wantCall: "state",
		},
		{
			name:     "installed but inactive",
			host:     &fakeRestartHost{load: "loaded", active: "inactive"},
			wantOut:  []string{"not active (inactive); not started"},
			wantCall: "state",
		},
		{
			name:     "active and matching, socket ready on the third try",
			host:     running(&fakeRestartHost{socketAfter: 2}, sha, sha),
			args:     []string{"--expect-commit", sha},
			wantOut:  []string{"restarted; socket ready in 200ms", "running serve (pid 42) commit " + sha, "expected commit " + sha, "readback: ok"},
			wantCall: "state try-restart socket socket socket mainpid version:/proc/42/exe version:" + bin,
		},
		{
			name:    "running differs from installed",
			host:    running(&fakeRestartHost{}, other, sha),
			wantErr: true,
			wantOut: []string{"running commit " + other + " differs from installed commit " + sha},
		},
		{
			name:    "running differs from expected",
			host:    running(&fakeRestartHost{}, sha, sha),
			args:    []string{"--expect-commit", other},
			wantErr: true,
			wantOut: []string{"running commit " + sha + " differs from expected commit " + other},
		},
		{
			name:    "socket never answers",
			host:    active(&fakeRestartHost{socketAfter: -1}),
			args:    []string{"--wait", "1s"},
			wantErr: true,
			wantOut: []string{"socket: not ready 1s after the restart"},
		},
		{
			name:    "MainPID zero",
			host:    active(&fakeRestartHost{pid: 0}),
			wantErr: true,
			wantOut: []string{"MainPID 0 after the restart"},
		},
		{
			name:    "running build has no commit",
			host:    running(&fakeRestartHost{}, "", sha),
			wantErr: true,
			wantOut: []string{"no commit cannot be compared"},
		},
		{
			name:     "missing binary",
			host:     &fakeRestartHost{},
			noBinary: true,
			wantErr:  true,
			wantOut:  []string{"--binary is required"},
		},

		// After the readback the running serve's resolved spawn root is printed,
		// from its environ and the --config and --socket in its cmdline, through the
		// resolution serve uses. It never changes the exit status.
		{
			name:    "spawn root: STATE_DIRECTORY is the persistent default",
			host:    running(&fakeRestartHost{}, sha, sha),
			setup:   withConfig("STATE_DIRECTORY=/var/lib/gk\x00", "", absConfig, false),
			wantOut: []string{"spawn root: /var/lib/gk/spawn (source: STATE_DIRECTORY); persistent", "readback: ok"},
			wantNot: []string{"WARNING"},
		},
		{
			name: "spawn root: a configured root wins and --config=value is read",
			host: running(&fakeRestartHost{}, sha, sha),
			setup: withConfig("STATE_DIRECTORY=/var/lib/gk\x00", "  spawn_root: /srv/gk/spawn\n",
				func(dir string) []string { return []string{"--config=" + filepath.Join(dir, "gk.yaml")} }, false),
			wantOut: []string{"spawn root: /srv/gk/spawn (source: config (identity.spawn_root)); persistent"},
		},
		{
			name:    "spawn root: the default inside the RuntimeDirectory is volatile and warns",
			host:    running(&fakeRestartHost{}, sha, sha),
			setup:   withConfig("RUNTIME_DIRECTORY=/run/gk\x00PATH=/bin\x00", "", absConfig, false, "--socket", "/run/gk/identity.sock"),
			wantOut: []string{"spawn root: /run/gk/spawn (source: socket-dir default); volatile", "spawn root: WARNING:", "RuntimeDirectory", "readback: ok"},
		},
		{
			name:    "spawn root: a volatile root keeps a failing readback's status",
			host:    running(&fakeRestartHost{}, other, sha),
			setup:   withConfig("RUNTIME_DIRECTORY=/run/gk\x00", "", absConfig, false, "--socket", "/run/gk/identity.sock"),
			wantErr: true,
			wantOut: []string{"readback: failed", "spawn root: WARNING:"},
		},
		{
			name:    "spawn root: a relative --config is read against the serve's cwd",
			host:    running(&fakeRestartHost{}, sha, sha),
			setup:   withConfig("STATE_DIRECTORY=/var/lib/gk\x00", "  spawn_root: /srv/rel/spawn\n", func(string) []string { return []string{"--config", "gk.yaml"} }, true),
			wantOut: []string{"spawn root: /srv/rel/spawn (source: config (identity.spawn_root)); persistent"},
		},
		{
			name:    "spawn root: serve's default config.yaml is read against the serve's cwd",
			host:    running(&fakeRestartHost{}, sha, sha),
			setup:   serveWithDefaultConfig,
			wantOut: []string{"spawn root: /srv/default/spawn (source: config (identity.spawn_root)); persistent"},
		},
		{
			name:    "spawn root: serve with no --config reads the file its own environment names, ahead of its cwd and user path",
			host:    running(&fakeRestartHost{}, sha, sha),
			setup:   serveWithEnvConfig,
			wantOut: []string{"spawn root: /srv/env/spawn (source: config (identity.spawn_root)); persistent"},
		},
		{
			name:    "spawn root: a relative --config with an unreadable cwd is a line, not a failure",
			host:    running(&fakeRestartHost{}, sha, sha),
			setup:   procFiles("PATH=/bin\x00", "", "--config", "gk.yaml"),
			wantOut: []string{"spawn root: not read: cwd of pid 42", "readback: ok"},
		},
		{
			name:    "spawn root: an unreadable environ is a line, not a failure",
			host:    running(&fakeRestartHost{}, sha, sha),
			setup:   withConfig("", "", absConfig, false),
			wantOut: []string{"spawn root: not read: environ of pid 42", "readback: ok"},
		},
		{
			name: "spawn root: an unreadable config is a line, not a failure",
			host: running(&fakeRestartHost{}, sha, sha),
			setup: func(t *testing.T, f *fakeRestartHost) {
				procFiles("PATH=/bin\x00", "", "--config", filepath.Join(t.TempDir(), "absent.yaml"))(t, f)
			},
			wantOut: []string{"spawn root: not read: config", "readback: ok"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.host.now = time.Unix(0, 0)
			if c.setup != nil {
				c.setup(t, c.host)
			}
			var out bytes.Buffer
			args := c.args
			if !c.noBinary {
				args = append([]string{"--binary", bin}, c.args...)
			}
			err := runServeRestartWith(args, c.host, &out)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v\n%s", err, c.wantErr, out.String())
			}
			if c.wantErr && !c.noBinary && !errors.Is(err, errServeRestartFailed) {
				t.Errorf("err = %v, want errServeRestartFailed", err)
			}
			text := out.String()
			if err != nil {
				text += err.Error()
			}
			for _, w := range c.wantOut {
				if !strings.Contains(text, w) {
					t.Errorf("output lacks %q:\n%s", w, text)
				}
			}
			for _, w := range c.wantNot {
				if strings.Contains(text, w) {
					t.Errorf("output has %q:\n%s", w, text)
				}
			}
			if c.wantCall != "" {
				got := strings.ReplaceAll(strings.Join(c.host.calls, " "), "version ", "version:")
				if got != c.wantCall {
					t.Errorf("calls = %q, want %q", got, c.wantCall)
				}
			}
			if c.name == "not installed" || c.name == "installed but inactive" || c.name == "systemctl not found" {
				for _, call := range c.host.calls {
					if call == "try-restart" {
						t.Errorf("restart was called")
					}
				}
			}
		})
	}
}

// serveWithEnvConfig scripts a serve whose cmdline names no --config but whose
// environment sets CLAGENTIC_GATEKEEPER_CONFIG; its cwd and user config
// directory hold other files that must lose.
func serveWithEnvConfig(t *testing.T, f *fakeRestartHost) {
	write := func(path, root string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("identity:\n  key_path: /nonexistent/key.pem\n  spawn_root: "+root+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir, home := t.TempDir(), t.TempDir()
	envFile := filepath.Join(t.TempDir(), "env.yaml")
	write(envFile, "/srv/env/spawn")
	write(filepath.Join(dir, "config.yaml"), "/srv/cwd/spawn")
	write(filepath.Join(home, ".config", filepath.FromSlash(configRelPath)), "/srv/user/spawn")
	f.proc = map[string]string{
		"42/cmdline": "/usr/local/bin/gatekeeper\x00serve\x00",
		"42/environ": "HOME=" + home + "\x00" + configEnvVar + "=" + envFile + "\x00",
		"42/cwd":     dir,
	}
}

// serveWithDefaultConfig scripts a serve whose cmdline names no --config: it
// read config.yaml in its own working directory.
func serveWithDefaultConfig(t *testing.T, f *fakeRestartHost) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("identity:\n  key_path: /nonexistent/key.pem\n  spawn_root: /srv/default/spawn\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.proc = map[string]string{
		"42/cmdline": "/usr/local/bin/gatekeeper\x00serve\x00",
		"42/environ": "PATH=/bin\x00",
		"42/cwd":     dir,
	}
}
