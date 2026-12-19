package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/internal/config"
	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// errServeRestartFailed is the exit-status carrier: the lines that say what
// failed are already on stdout.
var errServeRestartFailed = errors.New("serve-restart failed")

const (
	defaultServeUnit        = "clagentic-gatekeeper.service"
	defaultServeRestartWait = 30 * time.Second
	serveRestartPoll        = 100 * time.Millisecond
)

// restartHost is the boundary serve-restart crosses: the service manager, the
// socket, /proc and the clock. The real one is osRestartHost; tests inject a
// scripted one so every branch runs without a service manager.
type restartHost interface {
	// UnitState returns the unit's LoadState and ActiveState.
	UnitState(unit string) (load, active string, err error)
	// TryRestart restarts the unit only if it is running.
	TryRestart(unit string) error
	MainPID(unit string) (int, error)
	// SocketAnswers returns nil once the issuer answers a request on sock.
	SocketAnswers(sock string) error
	// Version runs `<exe> version --json` and returns what it reports.
	Version(exe string) (buildVersion, error)
	// ReadProc returns /proc/<pid>/<name> (environ or cmdline), NUL separated.
	ReadProc(pid int, name string) ([]byte, error)
	// ProcCwd returns the working directory of pid, where its relative paths resolve.
	ProcCwd(pid int) (string, error)
	Now() time.Time
	Sleep(d time.Duration)
}

// runServeRestart restarts the serve unit onto the installed build and proves
// it. It never starts, enables or stops anything else: a unit that is not
// installed or not active is reported and left alone, with exit 0.
func runServeRestart(args []string, stdout io.Writer) error {
	return runServeRestartWith(args, osRestartHost{systemctl: "systemctl"}, stdout)
}

func runServeRestartWith(args []string, host restartHost, stdout io.Writer) error {
	fs := flag.NewFlagSet("serve-restart", flag.ContinueOnError)
	unit := fs.String("unit", defaultServeUnit, "systemd unit that runs serve")
	binary := fs.String("binary", "", "installed gatekeeper binary the running serve must be (required)")
	expect := fs.String("expect-commit", "", "commit the running serve must report, for example the merged commit; checked only when set")
	wait := fs.Duration("wait", defaultServeRestartWait, "longest time to wait for the socket to answer after the restart")
	socket := fs.String("socket", "", "unix socket of the server (default identity.socket_path from --config, then "+identity.DefaultSocketPath+")")
	cfgPath := fs.String("config", "", "config file whose identity.socket_path names the socket")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *binary == "" {
		return errors.New("serve-restart: --binary is required")
	}
	if *wait <= 0 {
		return errors.New("serve-restart: --wait must be positive")
	}
	var cfg *config.Config
	if *cfgPath != "" {
		var err error
		if cfg, err = loadConfig(*cfgPath, os.Stderr); err != nil {
			return fmt.Errorf("serve-restart: load config: %w", err)
		}
	}
	sock, err := pickSocket(*socket, cfg, identity.DefaultSocketPath)
	if err != nil {
		return fmt.Errorf("serve-restart: %w", err)
	}

	load, active, err := host.UnitState(*unit)
	if errors.Is(err, exec.ErrNotFound) {
		fmt.Fprintln(stdout, "systemctl: not found; unit not restarted")
		return nil
	}
	if err != nil {
		fmt.Fprintf(stdout, "unit %s: state unreadable: %v\n", *unit, err)
		return errServeRestartFailed
	}
	if load == "" || load == "not-found" {
		fmt.Fprintf(stdout, "unit %s: not installed; nothing to restart\n", *unit)
		return nil
	}
	if active != "active" {
		fmt.Fprintf(stdout, "unit %s: not active (%s); not started\n", *unit, active)
		return nil
	}

	// Nothing but the restart and the readiness wait runs in this window. The
	// restart is a try-restart so a unit that stopped after the check above is
	// left stopped rather than started.
	start := host.Now()
	if err := host.TryRestart(*unit); err != nil {
		fmt.Fprintf(stdout, "unit %s: restart failed: %v\n", *unit, err)
		return errServeRestartFailed
	}
	// --wait bounds the wait after the restart returns, so the synchronous
	// try-restart does not eat into it; the printed duration still spans both.
	deadline := host.Now().Add(*wait)
	for {
		err = host.SocketAnswers(sock)
		if err == nil {
			break
		}
		if !host.Now().Before(deadline) {
			fmt.Fprintf(stdout, "socket: not ready %s after the restart (%s): %v\n", *wait, sock, err)
			return errServeRestartFailed
		}
		host.Sleep(serveRestartPoll)
	}
	fmt.Fprintf(stdout, "unit %s: restarted; socket ready in %s (%s)\n", *unit, host.Now().Sub(start).Round(time.Millisecond), sock)

	pid, err := host.MainPID(*unit)
	if err != nil {
		fmt.Fprintf(stdout, "readback: failed: cannot read MainPID of %s: %v\n", *unit, err)
		return errServeRestartFailed
	}
	if pid <= 0 {
		fmt.Fprintf(stdout, "readback: failed: %s has MainPID %d after the restart\n", *unit, pid)
		return errServeRestartFailed
	}
	running, err := host.Version("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		fmt.Fprintf(stdout, "readback: failed: running serve (pid %d): %v\n", pid, err)
		return errServeRestartFailed
	}
	installed, err := host.Version(*binary)
	if err != nil {
		fmt.Fprintf(stdout, "readback: failed: installed binary %s: %v\n", *binary, err)
		return errServeRestartFailed
	}
	runCommit, instCommit := commitOrUnknown(running), commitOrUnknown(installed)
	fmt.Fprintf(stdout, "readback: running serve (pid %d) commit %s; installed binary commit %s", pid, runCommit, instCommit)
	if *expect != "" {
		fmt.Fprintf(stdout, "; expected commit %s", *expect)
	}
	fmt.Fprintln(stdout)

	failed := true
	switch {
	case running.Commit == nil || installed.Commit == nil:
		fmt.Fprintln(stdout, "readback: failed: a build with no commit cannot be compared; rebuild with COMMIT set")
	case *running.Commit != *installed.Commit:
		fmt.Fprintf(stdout, "readback: failed: running commit %s differs from installed commit %s\n", runCommit, instCommit)
	case *expect != "" && *running.Commit != *expect:
		fmt.Fprintf(stdout, "readback: failed: running commit %s differs from expected commit %s\n", runCommit, *expect)
	default:
		fmt.Fprintln(stdout, "readback: ok")
		failed = false
	}
	// Informational only: whatever it finds, the exit status is the readback's.
	reportRunningSpawnRoot(stdout, host, pid)
	if failed {
		return errServeRestartFailed
	}
	return nil
}

// reportRunningSpawnRoot prints the spawn root the running serve resolved, its
// source and whether it is volatile, from that process's own environment and
// command line through the same resolution serve uses. A volatile root also gets
// a warning line. It never changes the exit status.
func reportRunningSpawnRoot(stdout io.Writer, host restartHost, pid int) {
	unread := func(format string, a ...any) {
		fmt.Fprintf(stdout, "spawn root: not read: "+format+"\n", a...)
	}
	environ, err := host.ReadProc(pid, "environ")
	if err != nil {
		unread("environ of pid %d: %v", pid, err)
		return
	}
	cmdline, err := host.ReadProc(pid, "cmdline")
	if err != nil {
		unread("cmdline of pid %d: %v", pid, err)
		return
	}
	env := map[string]string{}
	for _, kv := range strings.Split(string(environ), "\x00") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	cfgPath, socket := serveArgPaths(strings.Split(strings.TrimSuffix(string(cmdline), "\x00"), "\x00"))
	getenv := func(k string) string { return env[k] }
	if cfgPath == "" || !filepath.IsAbs(cfgPath) {
		// serve resolved a relative config, or the default chain, against its own
		// working directory and environment, not this process's.
		cwd, err := host.ProcCwd(pid)
		if err != nil {
			unread("cwd of pid %d, needed for the config it read: %v", pid, err)
			return
		}
		if cfgPath, err = resolveConfigIn(cfgPath, getenv, cwd, userConfigPathFrom(getenv), io.Discard); err != nil {
			unread("config of pid %d: %v", pid, err)
			return
		}
		if !filepath.IsAbs(cfgPath) {
			cfgPath = filepath.Join(cwd, cfgPath)
		}
	}
	cfg, err := loadConfig(cfgPath, io.Discard)
	if err != nil {
		unread("config %s named by pid %d: %v", cfgPath, pid, err)
		return
	}
	sock, err := pickSocket(socket, cfg, identity.DefaultSocketPath)
	if err != nil {
		unread("socket of pid %d: %v", pid, err)
		return
	}
	root, source := identity.ResolveSpawnRoot(cfg.Identity.SpawnRoot, sock, getenv)
	volatile, why := identity.SpawnRootVolatile(root, getenv)
	state := "persistent"
	if volatile {
		state = "volatile"
	}
	fmt.Fprintf(stdout, "spawn root: %s (source: %s); %s\n", root, source, state)
	if volatile {
		fmt.Fprintf(stdout, "spawn root: WARNING: %s; every restart removes its delivery directories. Set identity.spawn_root to a persistent directory, or give the unit StateDirectory= and leave it unset\n", why)
	}
}

// serveArgPaths returns the config and socket paths a serve command line names:
// the last --config/-config and --socket/-socket value, in either "--flag value"
// or "--flag=value" form. Each is "" when the line names none: a serve with no
// --config resolves one through resolveConfigIn, which a caller that can read
// that serve's environment and working directory does. serve-restart reads a
// running process's argv with it and serve-install reads a unit's ExecStart.
func serveArgPaths(args []string) (cfgPath, socket string) {
	for i := 0; i < len(args); i++ {
		for _, f := range []struct {
			names []string
			dst   *string
		}{{[]string{"--config", "-config"}, &cfgPath}, {[]string{"--socket", "-socket"}, &socket}} {
			for _, n := range f.names {
				if args[i] == n && i+1 < len(args) {
					*f.dst = args[i+1]
					i++
				} else if v, ok := strings.CutPrefix(args[i], n+"="); ok {
					*f.dst = v
				}
			}
		}
	}
	return cfgPath, socket
}

func commitOrUnknown(v buildVersion) string {
	if v.Commit == nil {
		return "unknown"
	}
	return *v.Commit
}

// osRestartHost is the real boundary.
type osRestartHost struct{ systemctl string }

func (h osRestartHost) show(unit string, props ...string) (map[string]string, error) {
	out, err := exec.Command(h.systemctl, "show", "--property="+strings.Join(props, ","), unit).Output()
	if err != nil {
		return nil, execError(err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			got[k] = v
		}
	}
	return got, nil
}

func (h osRestartHost) UnitState(unit string) (string, string, error) {
	got, err := h.show(unit, "LoadState", "ActiveState")
	if err != nil {
		return "", "", err
	}
	return got["LoadState"], got["ActiveState"], nil
}

func (h osRestartHost) TryRestart(unit string) error {
	_, err := exec.Command(h.systemctl, "try-restart", unit).Output()
	return execError(err)
}

func (h osRestartHost) MainPID(unit string) (int, error) {
	got, err := h.show(unit, "MainPID")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(got["MainPID"])
}

func (osRestartHost) SocketAnswers(sock string) error {
	_, err := identity.Client{Socket: sock, Timeout: selfCheckTimeout}.FetchJWKSBytes()
	return err
}

func (osRestartHost) Version(exe string) (buildVersion, error) {
	var v buildVersion
	out, err := exec.Command(exe, "version", "--json").Output()
	if err != nil {
		return v, execError(err)
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return v, fmt.Errorf("version --json output is not JSON: %w", err)
	}
	return v, nil
}

func (osRestartHost) ReadProc(pid int, name string) ([]byte, error) {
	return os.ReadFile("/proc/" + strconv.Itoa(pid) + "/" + name)
}

func (osRestartHost) ProcCwd(pid int) (string, error) {
	return os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd")
}

func (osRestartHost) Now() time.Time        { return time.Now() }
func (osRestartHost) Sleep(d time.Duration) { time.Sleep(d) }

// execError adds the command's stderr to a failed run.
func execError(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return err
}
