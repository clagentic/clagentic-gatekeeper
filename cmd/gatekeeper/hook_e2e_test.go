//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The built binary migrates a config its own loader refuses, and then mints on
// the result for a caller attestation.configured resolves.
func TestConfigMigrateThenMintThroughTheBuiltBinary(t *testing.T) {
	f := newAssertionFixture(t)
	bin := buildGatekeeper(t)
	p := writeTempConfig(t, deployedShape(f.srv.URL, f.jwks, filepath.Join(t.TempDir(), "mints.jsonl"), deployedShapeHead, formerSidecarsBlock, deployedShapeTail))
	t.Setenv("CLAGENTIC_IDENTITY_DIR", "")
	t.Setenv("EXAMPLE_SUBJECT", "example-caller")
	run := func(args ...string) (string, error) {
		out, err := exec.Command(bin, args...).CombinedOutput()
		return string(out), err
	}
	mint := []string{"mint", "--role", "builder", "--config", p, "--json"}

	if out, err := run(mint...); err == nil || !strings.Contains(out, "gatekeeper config migrate --config "+p) {
		t.Fatalf("mint on the unmigrated config: %v, want a refusal naming the migrate command\n%s", err, out)
	}
	if out, err := run("config", "migrate", "--config", p); err != nil {
		t.Fatalf("config migrate: %v\n%s", err, out)
	}
	out, err := run(mint...)
	if err != nil || !strings.Contains(out, `"subject":"example-caller"`) || !strings.Contains(out, `"source":"configured"`) {
		t.Fatalf("mint on the migrated config: %v\n%s", err, out)
	}
}

// buildGatekeeper compiles the real binary: the process adapter is a separate
// process, and the issuer attests it by its executable and parent chain, so only
// a built binary exercises the binding that matters.
func buildGatekeeper(t *testing.T) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go toolchain to build the binary under test")
	}
	bin := filepath.Join(t.TempDir(), "gatekeeper")
	cmd := exec.Command(goBin, "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// startServeProcess runs the real `gatekeeper serve` and waits for its socket.
func startServeProcess(t *testing.T, bin, cfg, sock string) {
	t.Helper()
	cmd := exec.Command(bin, "serve", "--config", cfg, "--socket", sock)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("serve exited: %v\n%s", err, stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve did not open its socket\n%s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type hookRun struct {
	stdout, stderr string
	code           int
}

func runBinary(t *testing.T, stdin string, name string, args ...string) hookRun {
	t.Helper()
	// A bound, so a command that hangs (for example after serve exited early)
	// fails the test instead of stalling the suite.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return hookRun{out.String(), errb.String(), code}
}

func claimsOf(t *testing.T, dir string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "identity.jwt"))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", raw)
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(body, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// The process adapter against a real serve: a launcher gets its child's
// assignment before exec.
func TestHookProcessAgainstARealServe(t *testing.T) {
	bin := buildGatekeeper(t)
	dir, key, defs := identityDeployment(t)
	sock := filepath.Join(dir, "id.sock")
	cfg := writeConfig(t, dir, "identity:\n  key_path: "+key+"\n  definitions_dir: "+defs+"\n  spawn_root: "+filepath.Join(dir, "spawn")+"\n")
	startServeProcess(t, bin, cfg, sock)

	r := runBinary(t, "", bin, "hook", "process", "--socket", sock, "--definition", "example-builder")
	line := strings.TrimSpace(r.stdout)
	procDir, ok := strings.CutPrefix(line, "CLAGENTIC_IDENTITY_DIR=")
	if r.code != 0 || !ok || strings.Count(r.stdout, "\n") != 1 || strings.Contains(r.stdout, "CLAGENTIC_IDENTITY_UNAVAILABLE") {
		t.Fatalf("hook process: %+v", r)
	}
	c := claimsOf(t, procDir)
	if c["grade"] != "workload" {
		t.Fatalf("process claims %v", c)
	}
	act := c["act"].(map[string]any)
	if act["sub"] != "agent:example-builder" {
		t.Fatalf("launcher-declared definition: %v", act)
	}
}

func TestHookProcessWithoutAnIssuerSignalsWhy(t *testing.T) {
	bin := buildGatekeeper(t)
	sock := filepath.Join(t.TempDir(), "absent.sock")
	// A launcher is told: the process adapter fails loudly and signals why.
	r := runBinary(t, "", bin, "hook", "process", "--socket", sock)
	if r.code == 0 || r.code == 2 || r.stdout != "CLAGENTIC_IDENTITY_UNAVAILABLE=issuer_unavailable\n" || r.stderr == "" {
		t.Fatalf("hook process without an issuer: %+v", r)
	}
}

// The process adapter's signal for each way the issuer path withholds an
// identity, through runHook (the dispatch the binary uses) against a real HTTP
// server on a unix socket. A usage failure withholds nothing and prints nothing.
func TestHookProcessUnavailabilitySignal(t *testing.T) {
	serve := func(status int, body string) string {
		sock := filepath.Join(t.TempDir(), "i.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return sock
	}
	refusal := func(code string) string { return `{"error":"` + code + `","message":"refused"}` }
	cases := []struct {
		name   string
		args   func() []string
		stdout string
	}{
		{"peer_uid_refused", func() []string { return []string{"process", "--socket", serve(403, refusal("peer_uid_refused"))} }, "CLAGENTIC_IDENTITY_UNAVAILABLE=owner_unsupported\n"},
		{"definition_unknown", func() []string { return []string{"process", "--socket", serve(400, refusal("definition_unknown"))} }, "CLAGENTIC_IDENTITY_UNAVAILABLE=issuer_unavailable\n"},
		{"origin_forbidden", func() []string { return []string{"process", "--socket", serve(403, refusal("origin_forbidden"))} }, "CLAGENTIC_IDENTITY_UNAVAILABLE=issuer_unavailable\n"},
		{"non-json 500", func() []string { return []string{"process", "--socket", serve(500, "boom")} }, "CLAGENTIC_IDENTITY_UNAVAILABLE=issuer_unavailable\n"},
		{"no listener", func() []string { return []string{"process", "--socket", filepath.Join(t.TempDir(), "none.sock")} }, "CLAGENTIC_IDENTITY_UNAVAILABLE=issuer_unavailable\n"},
		{"usage: origin human", func() []string { return []string{"process", "--socket", "/x", "--origin", "human"} }, ""},
		{"usage: non-plain definition", func() []string { return []string{"process", "--socket", "/x", "--definition", "../x"} }, ""},
		{"usage: unknown flag", func() []string { return []string{"process", "--bogus"} }, ""},
		{"usage: no socket", func() []string { return []string{"process"} }, ""},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		code := runHook(c.args(), &out, &errb)
		if code == 0 || code == 2 || out.String() != c.stdout || strings.Contains(out.String(), "CLAGENTIC_IDENTITY_DIR") || errb.Len() == 0 {
			t.Errorf("%s: code %d stdout %q stderr %q", c.name, code, out.String(), errb.String())
		}
	}
}

func TestHookProcessRefusesHumanOrigin(t *testing.T) {
	var out, errb bytes.Buffer
	// The launcher adapter fails loudly, with a non-blocking code.
	code := runHook([]string{"process", "--socket", "/x", "--origin", "human"}, &out, &errb)
	if code == 0 || code == 2 || !strings.Contains(errb.String(), "human") {
		t.Errorf("code %d stderr %q", code, errb.String())
	}
}

// The dispatcher never answers 2, a blocking verdict in a runtime's hook
// protocol.
func TestHookDispatcherNeverAnswersTwo(t *testing.T) {
	for _, args := range [][]string{nil, {"nope"}, {"process", "--bogus"}, {"claude-code", "session-start"}} {
		var out, errb bytes.Buffer
		if code := runHook(args, &out, &errb); code == 2 || code == 0 {
			t.Errorf("%v: code %d", args, code)
		}
	}
}

// The removed commands, through the built binary with real argv: each exits 1,
// prints its one line on stderr, writes nothing to stdout a runtime could read
// as a decision, creates no state directory and leaves a settings file as it was.
func TestRemovedHookAdapterCommands(t *testing.T) {
	bin := buildGatekeeper(t)
	work := t.TempDir()
	state := filepath.Join(work, "state")
	settings := filepath.Join(work, "settings.json")
	original := []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/opt/other/guard.py"}]}]}}`)
	if err := os.WriteFile(settings, original, 0o600); err != nil {
		t.Fatal(err)
	}
	absentSettings := filepath.Join(work, "absent-settings.json")
	bashPayload := `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"make build"}}`
	// Written out rather than read from the source, so a change to what a user is
	// told to do fails here.
	const (
		hookLine    = `gatekeeper hook claude-code was removed: delete the hook entries whose command runs "gatekeeper hook claude-code" from the Claude Code settings files that register it (user, project or local settings.json); see docs/SETUP.md, "Migrating off the Claude Code hook adapter"`
		installLine = `gatekeeper hooks-install was removed and edits nothing: stop calling it from any script or installer that runs it, and delete by hand the entries it wrote earlier to the Claude Code settings.json; see docs/SETUP.md, "Migrating off the Claude Code hook adapter"`
	)
	// A program an old entry ran through --compose. It leaves a file behind if
	// anything runs it.
	ran := filepath.Join(work, "guard-ran")
	guard := filepath.Join(work, "guard.sh")
	if err := os.WriteFile(guard, []byte("#!/bin/sh\n: > '"+ran+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	composed := func(args ...string) []string {
		return append([]string{"hook", "claude-code", "pre-tool-use-bash"}, args...)
	}
	named := `"` + guard + `"`
	for _, c := range []struct {
		name  string
		stdin string
		args  []string
		// composed is the quoted path the line also names, when it names one.
		composed string
	}{
		{"session-start", `{"hook_event_name":"SessionStart","session_id":"s1"}`, []string{"hook", "claude-code", "session-start", "--socket", "/x", "--state-dir", state}, ""},
		{"subagent-start", `{"hook_event_name":"SubagentStart","session_id":"s1","agent_id":"a1"}`, []string{"hook", "claude-code", "subagent-start", "--socket", "/x", "--state-dir", state}, ""},
		{"pre-tool-use-bash", bashPayload, []string{"hook", "claude-code", "pre-tool-use-bash", "--socket", "/x", "--state-dir", state, "--mode", "enforce"}, ""},
		{"user-prompt-submit", `{"session_id":"s1"}`, []string{"hook", "claude-code", "user-prompt-submit", "--socket", "/x", "--state-dir", state, "--refresh-below", "10m"}, ""},
		{"subagent-stop", `{"session_id":"s1","agent_id":"a1"}`, []string{"hook", "claude-code", "subagent-stop", "--socket", "/x", "--state-dir", state}, ""},
		{"no event, no stdin", "", []string{"hook", "claude-code"}, ""},
		{"unknown event, no stdin", "", []string{"hook", "claude-code", "no-such-event", "--state-dir", state}, ""},
		{"--compose and its value", bashPayload, composed("--compose", guard, "--upstream-timeout", "5s", "--socket", "/x"), named},
		{"--compose=value", bashPayload, composed("--socket", "/x", "--compose="+guard), named},
		{"-compose and its value", bashPayload, composed("-compose", guard), named},
		{"-compose=value", bashPayload, composed("-compose=" + guard), named},
		{"--compose with no value", bashPayload, composed("--socket", "/x", "--compose"), ""},
		{"--compose with an empty value", bashPayload, composed("--compose=", "--socket", "/x"), ""},
		{"--compose path with control characters", bashPayload, composed("--compose", "/opt/a\x1b[2J\nb"), `"/opt/a\x1b[2J\nb"`},
		{"hooks-install", "", []string{"hooks-install", "--runtime", "claude-code", "--settings", settings, "--socket", "/x", "--state-dir", state, "--binary", "/opt/gk/gatekeeper"}, ""},
		{"hooks-install --remove", "", []string{"hooks-install", "--runtime", "claude-code", "--settings", settings, "--remove"}, ""},
		{"hooks-install --dry-run", "", []string{"hooks-install", "--runtime", "claude-code", "--settings", settings, "--socket", "/x", "--dry-run"}, ""},
		{"hooks-install into a new file", "", []string{"hooks-install", "--runtime", "claude-code", "--settings", absentSettings, "--socket", "/x"}, ""},
		{"hooks-install with no flags", "", []string{"hooks-install"}, ""},
	} {
		want := hookLine
		if c.args[0] == "hooks-install" {
			want = installLine
		}
		if c.composed != "" {
			want += "; the hook at " + c.composed + ", which this entry ran through --compose, no longer runs since the new version was installed and has to be registered on its own"
		}
		r := runBinary(t, c.stdin, bin, c.args...)
		if r.code != 1 || r.stdout != "" || r.stderr != want+"\n" {
			t.Errorf("%s: %+v, want stderr %q", c.name, r, want)
		}
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("a removed command created the state directory: %v", err)
	}
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Errorf("the program named by --compose was run: %v", err)
	}
	if got, err := os.ReadFile(settings); err != nil || !bytes.Equal(got, original) {
		t.Errorf("the settings file changed: %q %v", got, err)
	}
	if _, err := os.Stat(absentSettings); !os.IsNotExist(err) {
		t.Errorf("hooks-install created a settings file: %v", err)
	}
}

func TestRenderAgentCommand(t *testing.T) {
	dir := t.TempDir()
	def := "---\nname: example-builder\ndescription: Builds.\ntools: [Read]\nroles: [builder]\n---\nbody\n"
	if err := os.WriteFile(filepath.Join(dir, "example-builder.md"), []byte(def), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runRenderAgent([]string{"--runtime", "claude-code", "--definitions-dir", dir, "example-builder"}, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "---\nname: example-builder\ndescription: Builds.\ntools: Read\n---\nbody\n" {
		t.Fatalf("%q", out.String())
	}
	if err := runRenderAgent([]string{"--runtime", "claude-code"}, &out); err == nil {
		t.Fatal("no definition accepted")
	}
	if err := runRenderAgent([]string{"--runtime", "codex", "x"}, &out); err == nil {
		t.Fatal("codex accepted: it is not in this release")
	}
}
