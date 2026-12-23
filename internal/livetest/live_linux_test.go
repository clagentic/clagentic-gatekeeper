//go:build linux

package livetest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	buildOnce sync.Once
	builtGK   string
	buildErr  error
	buildDir  string
)

// gatekeeperBinary builds the binary under test once for the package.
func gatekeeperBinary(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go toolchain to build the binary under test")
	}
	buildOnce.Do(func() {
		buildDir, buildErr = os.MkdirTemp("", "gkltest")
		if buildErr != nil {
			return
		}
		builtGK = filepath.Join(buildDir, "gatekeeper")
		cmd := exec.Command("go", "build", "-o", builtGK, "../../cmd/gatekeeper")
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = &buildFailure{err, string(out)}
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return builtGK
}

type buildFailure struct {
	err error
	out string
}

func (b *buildFailure) Error() string { return b.err.Error() + "\n" + b.out }

func TestMain(m *testing.M) {
	code := m.Run()
	if buildDir != "" {
		os.RemoveAll(buildDir)
	}
	os.Exit(code)
}

func parseReport(t *testing.T, raw string) (map[string]Result, map[string]int) {
	t.Helper()
	results := map[string]Result{}
	var summary map[string]int
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		var line struct {
			Result
			Summary map[string]int `json:"summary"`
		}
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			t.Fatalf("output line %q is not JSON: %v", sc.Text(), err)
		}
		if line.Summary != nil {
			summary = line.Summary
			continue
		}
		results[line.Shape] = line.Result
	}
	return results, summary
}

// shortParent is a parent directory for a run, short because the socket inside
// it is limited to 108 bytes and t.TempDir includes the test name.
func shortParent(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "p")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func leftovers(t *testing.T, parent string) []string {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// countPrefix is how many shapes have a name starting with prefix.
func countPrefix(all []shape, prefix string) int {
	n := 0
	for _, s := range all {
		if strings.HasPrefix(s.name, prefix) {
			n++
		}
	}
	return n
}

// Every shape passes, none skips, and nothing is left behind. The count comes
// from the set Run itself runs, so no shape list can be left out; the teardown
// result is the one extra pass.
func TestEveryShapePassesAndNothingIsLeftBehind(t *testing.T) {
	bin := gatekeeperBinary(t)
	parent := shortParent(t)
	var out bytes.Buffer
	code := Run(context.Background(), Options{Binary: bin, TempParent: parent}, &out)
	results, summary := parseReport(t, out.String())
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	for name, r := range results {
		if r.Status != Pass {
			t.Errorf("%s: %+v", name, r)
		}
	}
	want := len((&Env{}).allShapes())
	if summary["fail"] != 0 || summary["skip"] != 0 || summary["pass"] != want+1 {
		t.Fatalf("want %d shapes and the teardown passing, summary %v\n%s", want, summary, out.String())
	}
	if left := leftovers(t, parent); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

var (
	liveRun    = flag.Bool("live", false, "run the whole harness as the gate does, and log its output")
	liveShapes []string
)

func init() {
	flag.Func("live-shape", "with -live: run only shapes whose name starts with this prefix; repeatable, as cmd/livetest --shape", func(v string) error {
		liveShapes = append(liveShapes, v)
		return nil
	})
}

// liveOptions is what -live runs the harness with: the options cmd/livetest
// takes, plus the shape filter.
func liveOptions(bin, parent string) Options {
	return Options{Binary: bin, TempParent: parent, Shapes: liveShapes}
}

// TestRunOnThisHost is the harness as the gate runs it (cmd/livetest).
// go test ./internal/livetest -run RunOnThisHost -live -v
func TestRunOnThisHost(t *testing.T) {
	if !*liveRun {
		t.Skip("pass -live to run the harness on this host")
	}
	bin := gatekeeperBinary(t)
	var out bytes.Buffer
	code := Run(context.Background(), liveOptions(bin, shortParent(t)), &out)
	t.Logf("exit %d\n%s", code, out.String())
	if code != ExitOK {
		t.Fail()
	}
}

// The real go test entry, re-run as a child under -live: a gate fails on a
// shape filter that matches nothing, passes a filter that selects a shape, and
// skips without -live.
func TestRunOnThisHostAsGate(t *testing.T) {
	if *liveRun {
		t.Skip("the child run is the entry under test")
	}
	for name, c := range map[string]struct {
		args     []string
		wantFail bool
		want     string
	}{
		"AC3 one shape":               {[]string{"-live-shape=issuer/session-direct-cl"}, false, "issuer/session-direct-cl"},
		"AC4 prefix matching nothing": {[]string{"-live-shape=issuer/no-such-shape"}, true, "issuer/no-such-shape"},
		"AC6 no -live skips":          {nil, false, "SKIP"},
	} {
		args := []string{"-test.run=^TestRunOnThisHost$", "-test.v"}
		if name != "AC6 no -live skips" {
			args = append(args, "-live")
		}
		out, err := exec.Command(os.Args[0], append(args, c.args...)...).CombinedOutput()
		if (err != nil) != c.wantFail || !strings.Contains(string(out), c.want) {
			t.Errorf("%s: err %v, want fail=%v and %q in output\n%s", name, err, c.wantFail, c.want, out)
		}
		if name == "AC3 one shape" && strings.Contains(string(out), "adapter-") {
			t.Errorf("%s: shapes outside the filter ran\n%s", name, out)
		}
	}
}

// Interrupting the harness leaves no serve process, socket or directory behind.
func TestInterruptLeavesNothingBehind(t *testing.T) {
	bin := gatekeeperBinary(t)
	tools := t.TempDir()
	harness := filepath.Join(tools, "livetest")
	if out, err := exec.Command("go", "build", "-o", harness, "../../cmd/livetest").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	parent := shortParent(t)
	cmd := exec.Command(harness, "--binary", bin, "--temp-dir", parent)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	// The socket exists only once the harness's serve is up, so the interrupt has
	// a serve to stop; the shapes that follow keep the run going long enough for
	// it to land.
	deadline := time.Now().Add(60 * time.Second)
	for {
		socks, err := filepath.Glob(filepath.Join(parent, "*", "s.sock"))
		if err != nil {
			t.Fatal(err)
		}
		if len(socks) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the harness's serve never came up\n%s", out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case <-waited:
	case <-time.After(30 * time.Second):
		t.Fatal("the harness did not stop after the interrupt")
	}
	if code := cmd.ProcessState.ExitCode(); code != ExitInterrupted {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if left := leftovers(t, parent); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// A command wrapper returns the wrapped command's own exit status, so a shape
// that wraps a failing command fails instead of passing on the wrapper's last
// statement.
func TestWrapperReturnsWrappedExitStatus(t *testing.T) {
	failing, err := exec.LookPath("false")
	if err != nil {
		t.Skip("no false(1) on PATH")
	}
	e := &Env{Dir: t.TempDir(), Bin: failing}
	res, err := e.wrapped(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Code == 0 || !strings.Contains(res.Stderr, "wrapped") {
		t.Fatalf("wrapper masked the command's status: %+v", res)
	}
	res, err = e.wrappedIn(context.Background(), "{}")
	if err != nil {
		t.Fatal(err)
	}
	if res.Code == 0 {
		t.Fatalf("a wrapped command with input masked the command's status: %+v", res)
	}
}

// --shape keeps only shapes with a matching name prefix and reports a prefix
// that matches nothing; the configured-env-source and harness-grade mint shapes
// are each selectable alone by their own name.
func TestShapeSelection(t *testing.T) {
	e := &Env{}
	all := e.allShapes()
	for _, c := range []struct {
		prefixes  []string
		want      int
		unmatched int
	}{
		{nil, len(all), 0},
		{[]string{"mint-caller/configured-env-source"}, 1, 0},
		{[]string{"mint/no-assertion-configured-provider-harness-grade"}, 1, 0},
		{[]string{"mint-caller/configured-env-source", "mint/no-assertion-configured-provider-harness-grade"}, 2, 0},
		{[]string{"mint-caller/configured-env-sorce"}, 0, 1},
		{[]string{"mint-caller/configured-env-source", "nope"}, 1, 1},
		{[]string{"mint-caller/"}, countPrefix(all, "mint-caller/"), 0},
	} {
		kept, unmatched := selectShapes(all, c.prefixes)
		if len(kept) != c.want || len(unmatched) != c.unmatched {
			t.Errorf("%v: kept %d unmatched %v, want %d and %d", c.prefixes, len(kept), unmatched, c.want, c.unmatched)
		}
	}

	// Through the harness: a typo fails with a reason and runs nothing; a real
	// prefix runs only its shape, and the summary counts only that.
	bin := gatekeeperBinary(t)
	for _, c := range []struct {
		prefix   string
		wantCode int
		wantRan  int
	}{
		{"issuer/session-direct-cl", ExitOK, 1},
		{"issuer/no-such-shape", ExitFailed, 0},
	} {
		var out bytes.Buffer
		code := Run(context.Background(), Options{Binary: bin, TempParent: shortParent(t), Shapes: []string{c.prefix}}, &out)
		results, summary := parseReport(t, out.String())
		ran := 0
		for name := range results {
			if strings.HasPrefix(name, "issuer/") {
				ran++
			}
		}
		if code != c.wantCode || ran != c.wantRan || (c.wantCode == ExitFailed && results["shape-filter"].Reason == "") {
			t.Errorf("%s: exit %d ran %d summary %v\n%s", c.prefix, code, ran, summary, out.String())
		}
	}
}
