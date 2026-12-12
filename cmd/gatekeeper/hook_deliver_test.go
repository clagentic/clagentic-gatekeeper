//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lastDecision returns the decision of the last capture line in a warn-mode state
// directory.
func lastDecision(t *testing.T, state string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(state, "shapes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var e struct {
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &e); err != nil {
		t.Fatalf("capture line %q: %v", lines[len(lines)-1], err)
	}
	return e.Decision
}

// A deliver list through the built binary against a real serve: a listed call is
// rewritten, every other call is left alone, and with no list every call is
// rewritten as before. Warn mode records would-deliver for a listed call and
// not-listed for the rest.
func TestHookDeliverCommandAgainstARealServe(t *testing.T) {
	bin := buildGatekeeper(t)
	dir, key, defs := identityDeployment(t)
	sock := filepath.Join(dir, "id.sock")
	cfg := writeConfig(t, dir, "identity:\n  key_path: "+key+"\n  definitions_dir: "+defs+"\n  spawn_root: "+filepath.Join(dir, "spawn")+"\n")
	startServeProcess(t, bin, cfg, sock)

	call := func(state, mode string, flags []string, command string) hookRun {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Bash",
			"tool_input": map[string]any{"command": command},
		})
		args := append([]string{"hook", "claude-code", "pre-tool-use-bash", "--socket", sock, "--state-dir", state, "--mode", mode}, flags...)
		r := runBinary(t, string(payload), bin, args...)
		if r.code != 0 {
			t.Fatalf("%q: %+v", command, r)
		}
		return r
	}
	start := func(state, mode string) {
		t.Helper()
		r := runBinary(t, `{"hook_event_name":"SessionStart","session_id":"s1","source":"startup"}`, bin,
			"hook", "claude-code", "session-start", "--socket", sock, "--state-dir", state, "--mode", mode)
		if r.code != 0 || r.stdout != "" {
			t.Fatalf("session-start: %+v", r)
		}
	}

	deliverTool := []string{"--deliver-command", "tool push *"}
	withExempt := append([]string{"--exempt-command", "tool push --raw *"}, deliverTool...)
	rows := []struct {
		name    string
		flags   []string
		command string
		listed  bool
	}{
		{"listed", deliverTool, "tool push --flag x", true},
		{"listed exact", []string{"--deliver-command", "tool exact"}, "tool exact", true},
		{"unlisted python", deliverTool, "python3 tool.py", false},
		{"unlisted make", deliverTool, "make test", false},
		{"compound", deliverTool, "cd x && tool push", false},
		{"redirected", deliverTool, "tool push x > out", false},
		{"substitution", deliverTool, "tool push $(id)", false},
		{"exempt wins over deliver", withExempt, "tool push --raw x", false},
		{"no list rewrites everything", nil, "make test", true},
	}

	enforce := filepath.Join(t.TempDir(), "enforce")
	start(enforce, "enforce")
	for _, c := range rows {
		r := call(enforce, "enforce", c.flags, c.command)
		if !c.listed {
			if r.stdout != "" {
				t.Errorf("%s: an unlisted call was rewritten: %q", c.name, r.stdout)
			}
			continue
		}
		_, command := dirFromRewrite(t, r.stdout)
		if !strings.HasSuffix(command, "; "+c.command) {
			t.Errorf("%s: the original command was altered: %q", c.name, command)
		}
	}

	warn := filepath.Join(t.TempDir(), "warn")
	start(warn, "warn")
	for _, c := range rows {
		if r := call(warn, "warn", c.flags, c.command); r.stdout != "" {
			t.Errorf("%s: warn mode rewrote: %q", c.name, r.stdout)
		}
		want := "would-deliver"
		switch {
		case strings.Contains(c.name, "exempt"):
			want = "exempt-command"
		case !c.listed:
			want = "not-listed"
		}
		if got := lastDecision(t, warn); got != want {
			t.Errorf("%s: recorded %q, want %q", c.name, got, want)
		}
	}
}

// A deliver glob is written into the registered command as one argument per glob,
// converges on re-install, and goes with --remove; a malformed one is refused by
// hooks-install, which writes nothing, and by the hook, which exits 1.
func TestHooksInstallDeliverCommands(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "gk")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nfor a; do printf '%s\\n' \"$a\"; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, "settings.json")
	base := []string{"--runtime", "claude-code", "--settings", settings, "--socket", "/run/gk/id.sock", "--state-dir", "/var/cache/gk", "--binary", stub}
	install := func(extra ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runHooksInstall(append(append([]string{}, base...), extra...), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	delivered := func() []string {
		var got []string
		args := registeredArgs(t, settings)
		for i, a := range args {
			if a == "--deliver-command" && i+1 < len(args) {
				got = append(got, args[i+1])
			}
		}
		return got
	}

	install()
	plain, _ := os.ReadFile(settings)
	if strings.Contains(string(plain), "deliver") {
		t.Fatalf("the flag is off by default but the settings name it: %s", plain)
	}
	install("--deliver-command", "tool push *", "--deliver-command", "tool exact")
	if got := delivered(); len(got) != 2 || got[0] != "tool push *" || got[1] != "tool exact" {
		t.Fatalf("the hook received %q", got)
	}
	if out := install("--deliver-command", "tool push *", "--deliver-command", "tool exact"); !strings.Contains(out, "no change") {
		t.Fatalf("a re-run reported %q", out)
	}
	install()
	if again, _ := os.ReadFile(settings); !bytes.Equal(again, plain) {
		t.Fatalf("dropping the flag did not restore the settings\n%s\nwant\n%s", again, plain)
	}
	install("--deliver-command", "tool push *")
	if err := runHooksInstall([]string{"--runtime", "claude-code", "--settings", settings, "--remove"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadFile(settings); strings.Contains(string(left), "pre-tool-use-bash") {
		t.Fatalf("--remove left the entry: %s", left)
	}

	for name, glob := range malformedExemptGlobs {
		refused := filepath.Join(t.TempDir(), "settings.json")
		args := []string{"--runtime", "claude-code", "--settings", refused, "--socket", "/run/gk/id.sock", "--state-dir", "/var/cache/gk", "--binary", "/opt/gk/gatekeeper", "--deliver-command", glob}
		if err := runHooksInstall(args, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "deliver command") {
			t.Errorf("%s: hooks-install error %v", name, err)
		}
		if _, statErr := os.Stat(refused); !os.IsNotExist(statErr) {
			t.Errorf("%s: hooks-install wrote the settings file", name)
		}
		state := t.TempDir()
		var out, errb bytes.Buffer
		code := runHook([]string{"claude-code", "pre-tool-use-bash", "--state-dir", state, "--socket", "/x", "--deliver-command", glob},
			strings.NewReader(`{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"make build"}}`), &out, &errb)
		if code != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "deliver command") {
			t.Errorf("%s: hook code %d stdout %q stderr %q", name, code, out.String(), errb.String())
		}
	}
}
