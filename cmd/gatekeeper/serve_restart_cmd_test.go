package main

import (
	"bytes"
	"errors"
	"os/exec"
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
