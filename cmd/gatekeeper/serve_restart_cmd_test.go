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
	proc         map[string]string // "<pid>/<name>" to the file's bytes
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

// ReadProc answers from proc, keyed "<pid>/<name>", and records no call: the
// call-order rows predate it and must not change.
func (f *fakeRestartHost) ReadProc(pid int, name string) ([]byte, error) {
	if v, ok := f.proc[strconv.Itoa(pid)+"/"+name]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("no such file or directory")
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
	cases := []struct {
		name     string
		host     *fakeRestartHost
		args     []string
		noBinary bool
		wantErr  bool
		wantOut  []string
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
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.host.now = time.Unix(0, 0)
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

// After the readback serve-restart prints the spawn root the running serve
// resolved, from that process's environ and the --config and --socket in its
// cmdline, through the same resolution serve uses. It never changes the exit
// status.
func TestServeRestartReportsTheRunningSpawnRoot(t *testing.T) {
	const bin, sha = "/opt/test/gatekeeper", "aaaaaaaa"
	cfgWith := func(t *testing.T, identityLines string) string {
		p := filepath.Join(t.TempDir(), "gk.yaml")
		if err := os.WriteFile(p, []byte("identity:\n  key_path: /nonexistent/key.pem\n"+identityLines), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cmdline := func(args ...string) string { return strings.Join(append([]string{"/usr/local/bin/gatekeeper", "serve"}, args...), "\x00") + "\x00" }
	for _, tc := range []struct {
		name       string
		environ    string // "" leaves environ unreadable
		cmdline    func(t *testing.T) string
		commit     string // the running serve's commit; != sha makes the readback fail
		want       []string
		notWant    []string
		wantFailed bool
	}{
		{name: "STATE_DIRECTORY is the persistent default", environ: "STATE_DIRECTORY=/var/lib/gk\x00",
			cmdline: func(t *testing.T) string { return cmdline("--config", cfgWith(t, "")) },
			want:    []string{"spawn root: /var/lib/gk/spawn (source: STATE_DIRECTORY); persistent"}, notWant: []string{"WARNING"}},
		{name: "configured root wins", environ: "STATE_DIRECTORY=/var/lib/gk\x00",
			cmdline: func(t *testing.T) string { return cmdline("--config=" + cfgWith(t, "  spawn_root: /srv/gk/spawn\n")) },
			want:    []string{"spawn root: /srv/gk/spawn (source: config (identity.spawn_root)); persistent"}},
		{name: "default root inside the RuntimeDirectory is volatile and warns",
			environ: "RUNTIME_DIRECTORY=/run/gk\x00PATH=/bin\x00",
			cmdline: func(t *testing.T) string { return cmdline("--config", cfgWith(t, ""), "--socket", "/run/gk/identity.sock") },
			want:    []string{"spawn root: /run/gk/spawn (source: socket-dir default); volatile", "spawn root: WARNING:", "RuntimeDirectory"}},
		{name: "a volatile root does not change a failing readback's status",
			environ: "RUNTIME_DIRECTORY=/run/gk\x00", commit: "bbbbbbbb", wantFailed: true,
			cmdline: func(t *testing.T) string { return cmdline("--config", cfgWith(t, ""), "--socket", "/run/gk/identity.sock") },
			want:    []string{"readback: failed", "spawn root: WARNING:"}},
		{name: "unreadable environ is a line and not a failure", environ: "",
			cmdline: func(t *testing.T) string { return cmdline("--config", cfgWith(t, "")) },
			want:    []string{"spawn root: not read: environ of pid 42", "readback: ok"}},
		{name: "unreadable config is a line and not a failure", environ: "PATH=/bin\x00",
			cmdline: func(t *testing.T) string { return cmdline("--config", filepath.Join(t.TempDir(), "absent.yaml")) },
			want:    []string{"spawn root: not read: config", "readback: ok"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commit := tc.commit
			if commit == "" {
				commit = sha
			}
			host := &fakeRestartHost{
				load: "loaded", active: "active", pid: 42, now: time.Unix(0, 0),
				versions: map[string]string{"/proc/42/exe": commit, bin: sha},
				proc:     map[string]string{"42/cmdline": tc.cmdline(t)},
			}
			if tc.environ != "" {
				host.proc["42/environ"] = tc.environ
			}
			var out bytes.Buffer
			err := runServeRestartWith([]string{"--binary", bin}, host, &out)
			if (err != nil) != tc.wantFailed || (err != nil && !errors.Is(err, errServeRestartFailed)) {
				t.Fatalf("err = %v, wantFailed %v\n%s", err, tc.wantFailed, out.String())
			}
			for _, w := range tc.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output lacks %q:\n%s", w, out.String())
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(out.String(), w) {
					t.Errorf("output has %q:\n%s", w, out.String())
				}
			}
		})
	}
}
