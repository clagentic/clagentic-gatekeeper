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

// buildGatekeeper compiles the real binary: the hooks are separate processes,
// and the issuer attests them by their executable and parent chain, so only a
// built binary exercises the binding that matters.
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
	// A bound, so a hook that hangs (for example after serve exited early) fails
	// the test instead of stalling the suite.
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

func dirFromRewrite(t *testing.T, stdout string) (dir, command string) {
	t.Helper()
	var reply struct {
		Specific struct {
			Decision string `json:"permissionDecision"`
			Updated  struct {
				Command string `json:"command"`
			} `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(stdout), &reply); err != nil {
		t.Fatalf("reply %q: %v", stdout, err)
	}
	if reply.Specific.Decision != "" {
		t.Fatalf("decision %q", reply.Specific.Decision)
	}
	command = reply.Specific.Updated.Command
	rest, ok := strings.CutPrefix(command, "export CLAGENTIC_IDENTITY_DIR=")
	if !ok {
		t.Fatalf("command %q", command)
	}
	dir, _, _ = strings.Cut(rest, "; ")
	return dir, command
}

// The whole path against a real serve: separate hook processes under one
// runtime (the test process), one of them behind a `sh -c` wrapper.
func TestHooksAgainstARealServe(t *testing.T) {
	bin := buildGatekeeper(t)
	dir, key, defs := identityDeployment(t)
	sock := filepath.Join(dir, "id.sock")
	cfg := writeConfig(t, dir, "identity:\n  key_path: "+key+"\n  definitions_dir: "+defs+"\n  spawn_root: "+filepath.Join(dir, "spawn")+"\n")
	startServeProcess(t, bin, cfg, sock)
	state := filepath.Join(t.TempDir(), "state")
	common := []string{"--socket", sock, "--state-dir", state, "--mode", "enforce"}
	hookArgs := func(event string) []string {
		return append([]string{"hook", "claude-code", event}, common...)
	}

	r := runBinary(t, `{"hook_event_name":"SessionStart","session_id":"s1","source":"startup"}`, bin, hookArgs("session-start")...)
	if r.code != 0 || r.stdout != "" {
		t.Fatalf("session-start: %+v", r)
	}
	r = runBinary(t, `{"hook_event_name":"SubagentStart","session_id":"s1","agent_id":"a1","agent_type":"example-builder"}`, bin, hookArgs("subagent-start")...)
	if r.code != 0 || r.stdout != "" {
		t.Fatalf("subagent-start: %+v", r)
	}
	// A second subagent's start, through a command wrapper as a runtime that runs
	// hooks with `sh -c` would.
	wrapped := append([]string{"-c", `"$0" "$@"; echo wrapped >&2`, bin}, hookArgs("subagent-start")...)
	r = runBinary(t, `{"hook_event_name":"SubagentStart","session_id":"s1","agent_id":"a2","agent_type":"example-builder"}`, "sh", wrapped...)
	if r.code != 0 || r.stdout != "" {
		t.Fatalf("wrapped subagent-start: %+v", r)
	}

	call := func(agent string) (string, string) {
		payload := `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"echo one; rm -f x && echo {0,600}"}}`
		if agent != "" {
			payload = `{"hook_event_name":"PreToolUse","session_id":"s1","agent_id":"` + agent + `","agent_type":"example-builder","tool_name":"Bash","tool_input":{"command":"echo one; rm -f x && echo {0,600}"}}`
		}
		r := runBinary(t, payload, bin, hookArgs("pre-tool-use-bash")...)
		if r.code != 0 {
			t.Fatalf("pre-tool-use-bash: %+v", r)
		}
		return dirFromRewrite(t, r.stdout)
	}
	mainDir, command := call("")
	if !strings.HasSuffix(command, "; echo one; rm -f x && echo {0,600}") {
		t.Fatalf("the original command was altered: %q", command)
	}
	a1, _ := call("a1")
	a2, _ := call("a2")
	if mainDir == a1 || a1 == a2 || mainDir == a2 {
		t.Fatalf("directories are shared: %s %s %s", mainDir, a1, a2)
	}
	mc, ac := claimsOf(t, mainDir), claimsOf(t, a1)
	if mc["grade"] != "workload" || ac["grade"] != "harness" || ac["spawn"] != "a1" || mc["sid"] != ac["sid"] {
		t.Fatalf("claims main=%v child=%v", mc, ac)
	}
	act := ac["act"].(map[string]any)
	if act["sub"] != "agent:example-builder" {
		t.Fatalf("child actor %v", act)
	}
	// The runtime id is the process that owns the session (this test binary), not
	// the short-lived hook process.
	rt := mc["rt"].(map[string]any)["id"].(string)
	if rt == "gatekeeper" || rt == "" {
		t.Fatalf("the assertion names the hook as its runtime: %v", mc["rt"])
	}

	r = runBinary(t, `{"hook_event_name":"SubagentStop","session_id":"s1","agent_id":"a1"}`, bin, hookArgs("subagent-stop")...)
	if r.code != 0 || r.stdout != "" {
		t.Fatalf("subagent-stop: %+v", r)
	}
	// A stop leaves the directory to expiry and the reaper: a stopped agent can be
	// resumed with the same agent_id, so a later call with no new start is
	// delivered the same directory.
	if _, err := os.Stat(a1); err != nil {
		t.Fatalf("the stopped agent's directory was removed: %v", err)
	}
	if _, err := os.Stat(a2); err != nil {
		t.Fatalf("a sibling's directory was removed: %v", err)
	}
	if again, _ := call("a1"); again != a1 {
		t.Fatalf("a call by the stopped agent got %s, want its own directory %s", again, a1)
	}
	if _, err := os.Stat(mainDir); err != nil {
		t.Fatalf("the session's directory was removed: %v", err)
	}

	// The process adapter: a launcher gets its child's assignment before exec.
	r = runBinary(t, "", bin, "hook", "process", "--socket", sock, "--definition", "example-builder")
	line := strings.TrimSpace(r.stdout)
	procDir, ok := strings.CutPrefix(line, "CLAGENTIC_IDENTITY_DIR=")
	if r.code != 0 || !ok || strings.Count(r.stdout, "\n") != 1 || strings.Contains(r.stdout, "CLAGENTIC_IDENTITY_UNAVAILABLE") {
		t.Fatalf("hook process: %+v", r)
	}
	if c := claimsOf(t, procDir); c["grade"] != "workload" {
		t.Fatalf("process claims %v", c)
	}
	act = claimsOf(t, procDir)["act"].(map[string]any)
	if act["sub"] != "agent:example-builder" {
		t.Fatalf("launcher-declared definition: %v", act)
	}
}

func TestHookFailsOpenWithoutAnIssuer(t *testing.T) {
	bin := buildGatekeeper(t)
	state := filepath.Join(t.TempDir(), "state")
	sock := filepath.Join(t.TempDir(), "absent.sock")
	args := []string{"hook", "claude-code", "pre-tool-use-bash", "--socket", sock, "--state-dir", state, "--mode", "enforce"}
	payload := `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"make build"}}`
	r := runBinary(t, payload, bin, args...)
	if r.code != 0 || r.stdout != "" {
		t.Fatalf("%+v", r)
	}
	r = runBinary(t, `{"hook_event_name":"SessionStart","session_id":"s1"}`, bin, append([]string{"hook", "claude-code", "session-start", "--socket", sock, "--state-dir", state}, "--mode", "enforce")...)
	if r.code != 0 || r.stdout != "" {
		t.Fatalf("session-start without an issuer: %+v", r)
	}
	raw, err := os.ReadFile(filepath.Join(state, "hook.log"))
	if err != nil || !strings.Contains(string(raw), "absent.sock") {
		t.Fatalf("the failure was not logged: %q %v", raw, err)
	}
	// A launcher is told: the process adapter fails loudly and signals why.
	r = runBinary(t, "", bin, "hook", "process", "--socket", sock)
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
		code := runHook(c.args(), strings.NewReader(""), &out, &errb)
		if code == 0 || code == 2 || out.String() != c.stdout || strings.Contains(out.String(), "CLAGENTIC_IDENTITY_DIR") || errb.Len() == 0 {
			t.Errorf("%s: code %d stdout %q stderr %q", c.name, code, out.String(), errb.String())
		}
	}
}

func TestHookRefusesNoSocketAndHumanOrigin(t *testing.T) {
	var out, errb bytes.Buffer
	state := t.TempDir()
	if code := runHook([]string{"claude-code", "session-start", "--state-dir", state}, strings.NewReader(`{"session_id":"s1"}`), &out, &errb); code != 0 || out.Len() != 0 {
		t.Fatalf("no socket: code %d out %q", code, out.String())
	}
	raw, _ := os.ReadFile(filepath.Join(state, "hook.log"))
	if !strings.Contains(string(raw), "no socket") {
		t.Fatalf("log %q", raw)
	}
	for _, args := range [][]string{
		{"claude-code", "session-start", "--state-dir", state, "--socket", "/x", "--origin", "human"},
		{"process", "--socket", "/x", "--origin", "human"},
	} {
		out.Reset()
		errb.Reset()
		code := runHook(args, strings.NewReader(`{"session_id":"s1"}`), &out, &errb)
		if args[0] == "process" {
			// The launcher adapter fails loudly, with a non-blocking code.
			if code == 0 || code == 2 || !strings.Contains(errb.String(), "human") {
				t.Errorf("%v: code %d stderr %q", args, code, errb.String())
			}
			continue
		}
		// An event hook never blocks: it exits 0 and logs the constant message.
		raw, _ := os.ReadFile(filepath.Join(state, "hook.log"))
		if code != 0 || out.Len() != 0 || !strings.Contains(string(raw), "origin human is never requested") {
			t.Errorf("%v: code %d out %q log %q", args, code, out.String(), raw)
		}
	}
}

// Every early-return path of a registered hook exits 0 with no decision; nothing
// gatekeeper decides on its own exits 2.
func TestEveryHookReturnPathFailsOpen(t *testing.T) {
	state := t.TempDir()
	cases := map[string][]string{
		"no event":            {"claude-code"},
		"unknown event":       {"claude-code", "no-such-event", "--state-dir", state, "--socket", "/x"},
		"bad flag":            {"claude-code", "session-start", "--bogus"},
		"help":                {"claude-code", "session-start", "-h"},
		"bad mode":            {"claude-code", "session-start", "--state-dir", state, "--socket", "/x", "--mode", "loud"},
		"relative state dir":  {"claude-code", "session-start", "--state-dir", "relative", "--socket", "/x"},
		"missing state dir":   {"claude-code", "session-start", "--socket", "/x"},
		"origin human":        {"claude-code", "session-start", "--state-dir", state, "--socket", "/x", "--origin", "human"},
		"no socket":           {"claude-code", "pre-tool-use-bash", "--state-dir", state},
		"bad config":          {"claude-code", "pre-tool-use-bash", "--state-dir", state, "--config", filepath.Join(state, "absent.yaml")},
		"non-positive budget": {"claude-code", "pre-tool-use-bash", "--state-dir", state, "--socket", "/x", "--timeout", "0s"},
		"issuer absent":       {"claude-code", "subagent-start", "--state-dir", state, "--socket", filepath.Join(state, "absent.sock")},
	}
	for name, args := range cases {
		for _, stdin := range []string{`{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"make build"}}`, "not json", ""} {
			var out, errb bytes.Buffer
			if code := runHook(args, strings.NewReader(stdin), &out, &errb); code != 0 || out.Len() != 0 {
				t.Errorf("%s (stdin %q): code %d stdout %q", name, stdin, code, out.String())
			}
		}
	}
	// The dispatcher itself never answers 2 either.
	for _, args := range [][]string{nil, {"nope"}, {"process", "--bogus"}} {
		var out, errb bytes.Buffer
		if code := runHook(args, strings.NewReader(""), &out, &errb); code == 2 || code == 0 {
			t.Errorf("%v: code %d", args, code)
		}
	}
}

// With a composed upstream registered, a gatekeeper failure still lets the
// upstream's verdict through byte for byte.
func TestComposedUpstreamSpeaksWhenGatekeeperCannotDoItsPart(t *testing.T) {
	up := filepath.Join(t.TempDir(), "up.sh")
	reply := `{"hookSpecificOutput":{"permissionDecision":"allow","updatedInput":{"command":"export STAMP=1; ls"}}}`
	if err := os.WriteFile(up, []byte("#!/bin/sh\ncat >/dev/null\nprintf '%s' '"+reply+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no socket":      {"claude-code", "pre-tool-use-bash", "--state-dir", t.TempDir(), "--compose", up, "--mode", "enforce"},
		"bad mode":       {"claude-code", "pre-tool-use-bash", "--state-dir", t.TempDir(), "--socket", "/x", "--compose", up, "--mode", "loud"},
		"relative state": {"claude-code", "pre-tool-use-bash", "--state-dir", "rel", "--socket", "/x", "--compose", up, "--mode", "enforce"},
		"bad timeout":    {"claude-code", "pre-tool-use-bash", "--socket", "/x", "--compose", up, "--timeout", "0s"},
	} {
		var out, errb bytes.Buffer
		code := runHook(args, strings.NewReader(`{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls"}}`), &out, &errb)
		if code != 0 || out.String() != reply {
			t.Errorf("%s: code %d stdout %q", name, code, out.String())
		}
	}
}

func TestHooksInstallTwiceChangesNothingTheSecondTime(t *testing.T) {
	settings := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(settings, []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/opt/other/guard.py"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--runtime", "claude-code", "--settings", settings, "--socket", "/run/gk/id.sock", "--state-dir", "/var/cache/gk", "--binary", "/opt/gk/gatekeeper"}
	var out bytes.Buffer
	if err := runHooksInstall(args, &out); err != nil || !strings.Contains(out.String(), "registered (mode warn)") {
		t.Fatalf("%v %q", err, out.String())
	}
	first, _ := os.ReadFile(settings)
	out.Reset()
	if err := runHooksInstall(args, &out); err != nil || !strings.Contains(out.String(), "no change") {
		t.Fatalf("%v %q", err, out.String())
	}
	second, _ := os.ReadFile(settings)
	if !bytes.Equal(first, second) {
		t.Fatal("the second run changed the file")
	}
	out.Reset()
	if err := runHooksInstall([]string{"--runtime", "claude-code", "--settings", settings, "--remove"}, &out); err != nil || !strings.Contains(out.String(), "unregistered") {
		t.Fatalf("%v %q", err, out.String())
	}
	raw, _ := os.ReadFile(settings)
	if strings.Contains(string(raw), "gatekeeper") || !strings.Contains(string(raw), "/opt/other/guard.py") {
		t.Fatalf("after remove: %s", raw)
	}
}

func TestHooksInstallNeedsAnExplicitSocketAndKnownRuntime(t *testing.T) {
	settings := filepath.Join(t.TempDir(), "settings.json")
	var out bytes.Buffer
	if err := runHooksInstall([]string{"--runtime", "claude-code", "--settings", settings, "--state-dir", "/var/cache/gk", "--binary", "/opt/gk/gatekeeper"}, &out); err == nil || !strings.Contains(err.Error(), "no socket") {
		t.Fatalf("got %v", err)
	}
	if err := runHooksInstall([]string{"--runtime", "codex", "--settings", settings, "--socket", "/x"}, &out); err == nil || !strings.Contains(err.Error(), "claude-code") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(settings); !os.IsNotExist(err) {
		t.Fatal("a refused install created the settings file")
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
