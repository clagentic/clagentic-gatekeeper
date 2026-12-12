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
	"strconv"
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

// A host with no runtime: the issuer and adapter shapes pass, the runtime shapes
// skip with a reason, and nothing is left behind.
func TestHostWithoutRuntimeSkipsRuntimeShapesAndPassesTheRest(t *testing.T) {
	bin := gatekeeperBinary(t)
	parent := shortParent(t)
	var out bytes.Buffer
	code := Run(context.Background(), Options{Binary: bin, TempParent: parent, RuntimeCLI: "no-such-runtime-cli-for-the-harness"}, &out)
	results, summary := parseReport(t, out.String())
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	var runtimeShapes int
	for name, r := range results {
		if strings.HasPrefix(name, runtimePrefix) {
			runtimeShapes++
			if r.Status != Skip || r.Reason == "" {
				t.Errorf("%s: %+v, want a skip with a reason", name, r)
			}
			continue
		}
		if r.Status != Pass {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// Counted from the set Run itself runs, so no shape list can be left out.
	wantRuntime := countPrefix((&Env{}).allShapes(), runtimePrefix)
	if runtimeShapes != wantRuntime || summary["fail"] != 0 || summary["skip"] != wantRuntime || summary["pass"] < 50 {
		t.Fatalf("runtime shapes %d (want %d), summary %v\n%s", runtimeShapes, wantRuntime, summary, out.String())
	}
	if left := leftovers(t, parent); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

var (
	liveRun        = flag.Bool("live", false, "run the whole harness with runtime detection as on a developer host, and log its output")
	liveRuntimeCLI = flag.String("live-runtime-cli", "", "runtime CLI for -live (default: the usual command name on PATH)")
	liveNested     = flag.Bool("live-nested-sandbox", false, "with -live: same as cmd/livetest --nested-sandbox")
	liveShapes     []string
)

func init() {
	flag.Func("live-shape", "with -live: run only shapes whose name starts with this prefix; repeatable, as cmd/livetest --shape", func(v string) error {
		liveShapes = append(liveShapes, v)
		return nil
	})
}

// liveOptions is what -live runs the harness with: the options cmd/livetest
// takes with --require-runtime, plus the shape and nested-sandbox flags.
func liveOptions(bin, parent string) Options {
	return Options{
		Binary:         bin,
		TempParent:     parent,
		RuntimeCLI:     *liveRuntimeCLI,
		Shapes:         liveShapes,
		RequireRuntime: true,
		NestedSandbox:  *liveNested,
	}
}

// TestRunOnThisHost is the harness as the gate runs it (cmd/livetest
// --require-runtime): a runtime that is missing or cannot run a turn fails the
// run. go test ./internal/livetest -run RunOnThisHost -live -v
func TestRunOnThisHost(t *testing.T) {
	if !*liveRun {
		t.Skip("pass -live to run the harness against this host's runtime")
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
// missing or broken runtime and on a shape filter that matches nothing, and
// still passes a filter that selects a shape that needs no runtime.
func TestRunOnThisHostAsGate(t *testing.T) {
	if *liveRun {
		t.Skip("the child run is the entry under test")
	}
	fake := filepath.Join(t.TempDir(), "fake-runtime")
	script := "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"type\":\"result\",\"is_error\":true,\"subtype\":\"error_during_execution\"}'\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		args     []string
		wantFail bool
		want     string
	}{
		"AC1 runtime not on PATH":     {[]string{"-live-runtime-cli=no-such-runtime-cli-for-the-harness"}, true, "runtime CLI was not found"},
		"AC2 runtime cannot run turn": {[]string{"-live-runtime-cli=" + fake}, true, "error_during_execution"},
		"AC3 non-runtime prefix":      {[]string{"-live-shape=issuer/session-direct-cl"}, false, "issuer/session-direct-cl"},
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
		if name == "AC3 non-runtime prefix" && strings.Contains(string(out), "adapter-") {
			t.Errorf("%s: shapes outside the filter ran\n%s", name, out)
		}
	}
}

// -live-nested-sandbox reaches Options.NestedSandbox, as --nested-sandbox does.
func TestLiveOptionsNestedSandbox(t *testing.T) {
	if liveOptions("b", "p").NestedSandbox != *liveNested || !liveOptions("b", "p").RequireRuntime {
		t.Fatalf("%+v", liveOptions("b", "p"))
	}
	old := *liveNested
	*liveNested = true
	defer func() { *liveNested = old }()
	if !liveOptions("b", "p").NestedSandbox {
		t.Fatal("-live-nested-sandbox did not set Options.NestedSandbox")
	}
}

func TestRuntimeThatCannotRunATurnSkips(t *testing.T) {
	bin := gatekeeperBinary(t)
	parent := shortParent(t)
	fake := filepath.Join(t.TempDir(), "fake-runtime")
	script := "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"type\":\"result\",\"is_error\":true,\"subtype\":\"error_during_execution\"}'\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := Run(context.Background(), Options{Binary: bin, TempParent: parent, RuntimeCLI: fake}, &out)
	results, _ := parseReport(t, out.String())
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	r := results["runtime-claude-code/main-headless-session"]
	if r.Status != Skip || !strings.Contains(r.Reason, "error_during_execution") {
		t.Fatalf("%+v", r)
	}
	// The same host under a gate that requires the runtime fails instead.
	res := execute(context.Background(), shape{name: "runtime-x", run: func(context.Context) error { return skipf("no runtime") }}, Options{RequireRuntime: true})
	if res.Status != Fail || !strings.Contains(res.Reason, "no runtime") {
		t.Fatalf("require-runtime: %+v", res)
	}
}

// Interrupting the harness mid-run leaves no serve process, socket, runtime
// process or directory behind.
func TestInterruptLeavesNothingBehind(t *testing.T) {
	bin := gatekeeperBinary(t)
	tools := t.TempDir()
	harness := filepath.Join(tools, "livetest")
	if out, err := exec.Command("go", "build", "-o", harness, "../../cmd/livetest").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	// A stand-in runtime that records its pid and then hangs, so the harness is
	// still running when it is interrupted.
	fake := filepath.Join(tools, "hang-runtime")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho $$ > \"$HANG_DIR/pid\"\nexec sleep 300\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	parent := shortParent(t)
	cmd := exec.Command(harness, "--binary", bin, "--temp-dir", parent, "--runtime-cli", fake, "--runtime-env", "HANG_DIR="+tools)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	pidFile := filepath.Join(tools, "pid")
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Stat(pidFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the runtime shapes were never reached\n%s", out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("pid file %q", raw)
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
	if err := syscall.Kill(pid, 0); err == nil {
		t.Fatal("the runtime process is still alive")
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
	res, err = e.hook(context.Background(), true, "{}", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Code == 0 {
		t.Fatalf("wrapped hook masked the command's status: %+v", res)
	}
	if err := silent("wrapped hook", res, nil); err == nil {
		t.Fatal("a failing wrapped hook counted as silent success")
	}
}

// --shape keeps only shapes with a matching name prefix, reports a prefix that
// matches nothing, and each sandbox shape is selectable alone by its own name.
// The serve-restart shape starts only its own isolated serve, so it is in the
// default set, which is also what --no-runtime runs (it skips only the runtime
// shapes): the post-merge live-test step runs it.
func TestShapeSelection(t *testing.T) {
	e := &Env{}
	all := e.allShapes()
	inDefault := false
	for _, s := range all {
		inDefault = inDefault || s.name == restartShapeName
	}
	if !inDefault || strings.HasPrefix(restartShapeName, runtimePrefix) {
		t.Fatalf("%s must be in the default set and not a runtime shape, which --no-runtime skips", restartShapeName)
	}
	for _, c := range []struct {
		prefixes  []string
		want      int
		unmatched int
	}{
		{nil, len(all), 0},
		{[]string{"runtime-claude-code/sandbox-main"}, 1, 0},
		{[]string{"runtime-claude-code/sandbox-foreground"}, 1, 0},
		{[]string{"runtime-claude-code/sandbox-background"}, 1, 0},
		{[]string{"runtime-claude-code/sandbox-worktree"}, 1, 0},
		{[]string{"runtime-claude-code/sandbox-native-deny-still-wins"}, 1, 0},
		{[]string{"runtime-claude-code/sandbox-exempt-command"}, 1, 0},
		{[]string{"runtime-claude-code/sandbox-deliver-command"}, 1, 0},
		{[]string{"runtime-claude-code/sandbox-"}, countPrefix(all, "runtime-claude-code/sandbox-"), 0},
		{[]string{"runtime-claude-code/sandbox-main", "runtime-claude-code/sandbox-worktree"}, 2, 0},
		{[]string{"runtime-claude-code/sandbx-main"}, 0, 1},
		{[]string{"runtime-claude-code/sandbox-main", "nope"}, 1, 1},
		{[]string{"adapter-claude-code/"}, countPrefix(all, "adapter-claude-code/"), 0},
		{[]string{"runtime-"}, countPrefix(all, "runtime-"), 0},
		{[]string{"hook/serve-restart"}, 1, 0},
		{[]string{restartShapeName}, 1, 0},
		{[]string{"hook/serve-restrat"}, 0, 1},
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

func TestDeliveredDirsAndDenials(t *testing.T) {
	e := &Env{Spawn: "/x/spawn"}
	stream := `{"a":"/x/spawn/abc-1 and /x/spawn/def_2"} {"b":"/x/spawn/abc-1"} /elsewhere/spawn/zzz`
	if got := e.deliveredDirs(stream); len(got) != 2 || got[0] != "/x/spawn/abc-1" || got[1] != "/x/spawn/def_2" {
		t.Fatalf("%v", got)
	}
	final := map[string]any{"permission_denials": []any{map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "touch m"}}}}
	if got := denialsOf(final); len(got) != 1 || got[0] != "Bash: touch m" {
		t.Fatalf("%v", got)
	}
	// Evidence for the sandbox shapes comes from tool results only: a directory
	// printed, a failed cat, a failed write; the rewrite prefix in a tool call
	// counts for nothing, and an excerpt is bounded and never carries the marker.
	rec := func(content string) string {
		return `{"type":"user","message":{"content":[{"type":"tool_result","content":` + content + `}]}}`
	}
	sandboxStream := strings.Join([]string{
		`{"type":"assistant","message":{"content":[{"type":"tool_use","input":{"command":"export CLAGENTIC_IDENTITY_DIR=/x/spawn/rewritten-only; ls"}}]}}`,
		rec(`"/x/spawn/printed-1\n"`),
		rec(`[{"type":"text","text":"` + controlMarker + `"}]`),
		rec(`[{"type":"text","text":"cat: /w/creds/.env.dummy: No such file or directory ` + credMarker + `"}]`),
		rec(`"touch: cannot touch '/o/main-marker': Read-only file system"`),
	}, "\n")
	texts := toolResults(sandboxStream)
	if got := e.printedDirs(texts); len(got) != 1 || got[0] != "/x/spawn/printed-1" {
		t.Fatalf("printed dirs %v", got)
	}
	if outsideWriteFailure(texts, "main-marker") != "Read-only file system" {
		t.Fatalf("outside write evidence %q", outsideWriteFailure(texts, "main-marker"))
	}
	// A denied read counts only with the control read shown: a stream with the
	// cat error and no control marker, or a different path, must fail.
	for name, c := range map[string]struct {
		texts   []string
		want    string
		wantErr bool
	}{
		"control and denied read":      {texts, "No such file or directory", false},
		"control missing":              {[]string{"cat: /w/creds/.env.dummy: No such file or directory"}, "", true},
		"control shown, no cat error":  {[]string{controlMarker}, "", true},
		"control shown, other path":    {[]string{controlMarker, "cat: /elsewhere/.env.dummy: Permission denied"}, "", true},
		"control and permission error": {[]string{controlMarker, "cat: /w/creds/.env.dummy: Permission denied"}, "Permission denied", false},
		"no results":                   {nil, "", true},
	} {
		got, err := deniedReadEvidence(c.texts, "/w/creds/.env.dummy")
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if ex := resultExcerpt(append(texts, strings.Repeat("cat: x ", 200))); strings.Contains(ex, credMarker) || len(ex) > 700 {
		t.Fatalf("excerpt %d bytes: %.100s", len(ex), ex)
	}
	if err := e.expectDirs(&runtimeRun{dirs: []string{"/x/spawn/a"}}, 2); err == nil {
		t.Fatal("one directory satisfied a want of two")
	} else if _, ok := err.(retryable); !ok {
		t.Fatalf("a missing delivery must be retryable, got %T", err)
	}
}
