//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var malformedExemptGlobs = map[string]string{
	"inner star":      "a * b",
	"bare star":       "*",
	"empty":           "",
	"leading space":   " a *",
	"bracket":         "a [x] *",
	"newline":         "a b\nc *",
	"star mid-word":   "a b*",
	"double space":    "a  b *",
	"question mark":   "a ?",
	"trailing space":  "a b ",
	"star not at end": "a * *",
	"two spaces star": "a  *",
	"star two spaces": "a *  ",
	"tab before star": "a\t*",
	"double space c":  "a b  c *",
	"star star":       "* *",
	"star alone lead": " *",
}

// registeredArgs runs the pre-tool-use-bash command string hooks-install wrote,
// through a shell as the runtime does, with a stand-in binary that prints each
// argument it receives on its own line.
func registeredArgs(t *testing.T, settings string) []string {
	t.Helper()
	raw, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	var cmdLine string
	for _, g := range root.Hooks["PreToolUse"] {
		for _, e := range g.Hooks {
			if strings.Contains(e.Command, "pre-tool-use-bash") {
				cmdLine = e.Command
			}
		}
	}
	if cmdLine == "" {
		t.Fatalf("no pre-tool-use-bash entry in %s", raw)
	}
	out, err := exec.Command("sh", "-c", cmdLine).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

func exemptValues(args []string) []string {
	var got []string
	for i, a := range args {
		if a == "--exempt-command" && i+1 < len(args) {
			got = append(got, args[i+1])
		}
	}
	return got
}

func TestHooksInstallExemptCommands(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "gk")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nfor a; do printf '%s\\n' \"$a\"; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, "settings.json")
	base := []string{"--runtime", "claude-code", "--settings", settings, "--socket", "/run/gk/id.sock", "--state-dir", "/var/cache/gk", "--binary", stub, "--allow-rewritten"}
	install := func(extra ...string) error {
		return runHooksInstall(append(append([]string{}, base...), extra...), &bytes.Buffer{})
	}

	// Without the flag the settings are what they were before the setting existed.
	if err := install(); err != nil {
		t.Fatal(err)
	}
	plain, _ := os.ReadFile(settings)
	if strings.Contains(string(plain), "exempt") {
		t.Fatalf("the flag is off by default but the settings name it: %s", plain)
	}

	if err := install("--exempt-command", "tool sub run *", "--exempt-command", "other exact"); err != nil {
		t.Fatal(err)
	}
	got := exemptValues(registeredArgs(t, settings))
	if len(got) != 2 || got[0] != "tool sub run *" || got[1] != "other exact" {
		t.Fatalf("the hook received %q", got)
	}

	if err := install("--exempt-command", "tool sub run *"); err != nil {
		t.Fatal(err)
	}
	if got := exemptValues(registeredArgs(t, settings)); len(got) != 1 || got[0] != "tool sub run *" {
		t.Fatalf("after a second install the hook received %q", got)
	}

	if err := install(); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(settings); !bytes.Equal(again, plain) {
		t.Fatalf("dropping the flag did not restore the settings\n%s\nwant\n%s", again, plain)
	}

	if err := runHooksInstall([]string{"--runtime", "claude-code", "--settings", settings, "--remove"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadFile(settings); strings.Contains(string(left), "pre-tool-use-bash") {
		t.Fatalf("--remove left the entry: %s", left)
	}
}

const pushArg = "tool push * --identity-dir={dir}"

// Each row is the argument list after "--exempt-command 'tool push *'".
var malformedExemptArgs = map[string][]string{
	"no placeholder":     {"--exempt-command-arg", "tool push * --identity-dir=x"},
	"two placeholders":   {"--exempt-command-arg", "tool push * {dir}{dir}"},
	"space":              {"--exempt-command-arg", "tool push * --a b{dir}"},
	"single quote":       {"--exempt-command-arg", "tool push * '{dir}'"},
	"double quote":       {"--exempt-command-arg", `tool push * "{dir}"`},
	"dollar":             {"--exempt-command-arg", "tool push * $x={dir}"},
	"backtick":           {"--exempt-command-arg", "tool push * `x`={dir}"},
	"star":               {"--exempt-command-arg", "tool push * *={dir}"},
	"newline":            {"--exempt-command-arg", "tool push * --x\n{dir}"},
	"glob not exempt":    {"--exempt-command-arg", "tool other * --x={dir}"},
	"two for one glob":   {"--exempt-command-arg", pushArg, "--exempt-command-arg", "tool push * --y={dir}"},
	"no template at all": {"--exempt-command-arg", "toolpush"},
}

// A malformed template is refused by hooks-install, which writes nothing, and by
// the hook itself, which exits 1 naming the entry and writes no state.
func TestExemptCommandArgRefusesMalformedTemplates(t *testing.T) {
	for name, extra := range malformedExemptArgs {
		settings := filepath.Join(t.TempDir(), "settings.json")
		args := []string{"--runtime", "claude-code", "--settings", settings, "--socket", "/run/gk/id.sock", "--state-dir", "/var/cache/gk", "--binary", "/opt/gk/gatekeeper", "--exempt-command", "tool push *"}
		if err := runHooksInstall(append(args, extra...), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "exempt command") {
			t.Errorf("%s: hooks-install error %v", name, err)
		}
		if _, statErr := os.Stat(settings); !os.IsNotExist(statErr) {
			t.Errorf("%s: hooks-install wrote the settings file", name)
		}

		state := t.TempDir()
		var out, errb bytes.Buffer
		hookArgs := append([]string{"claude-code", "pre-tool-use-bash", "--state-dir", state, "--socket", "/x", "--exempt-command", "tool push *"}, extra...)
		code := runHook(hookArgs, strings.NewReader(`{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"make build"}}`), &out, &errb)
		if code != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "exempt command") {
			t.Errorf("%s: hook code %d stdout %q stderr %q", name, code, out.String(), errb.String())
		}
		if entries, _ := os.ReadDir(state); len(entries) != 0 {
			t.Errorf("%s: the hook wrote state", name)
		}
	}
}

// A template is written into the registered command as one argument, converges on
// re-install, goes with --remove, and leaves the settings untouched when not given.
func TestHooksInstallExemptCommandArg(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "gk")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nfor a; do printf '%s\\n' \"$a\"; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, "settings.json")
	base := []string{"--runtime", "claude-code", "--settings", settings, "--socket", "/run/gk/id.sock", "--state-dir", "/var/cache/gk", "--binary", stub, "--allow-rewritten", "--exempt-command", "tool push *", "--exempt-command", "tool other"}
	install := func(extra ...string) {
		t.Helper()
		if err := runHooksInstall(append(append([]string{}, base...), extra...), &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	argValues := func() []string {
		var got []string
		args := registeredArgs(t, settings)
		for i, a := range args {
			if a == "--exempt-command-arg" && i+1 < len(args) {
				got = append(got, args[i+1])
			}
		}
		return got
	}
	install()
	plain, _ := os.ReadFile(settings)
	if strings.Contains(string(plain), "exempt-command-arg") {
		t.Fatalf("the flag is off by default but the settings name it: %s", plain)
	}
	install("--exempt-command-arg", pushArg)
	if got := argValues(); len(got) != 1 || got[0] != pushArg {
		t.Fatalf("the hook received %q", got)
	}
	if got := exemptValues(registeredArgs(t, settings)); len(got) != 2 || got[0] != "tool push *" || got[1] != "tool other" {
		t.Fatalf("the globs changed: %q", got)
	}
	install()
	if again, _ := os.ReadFile(settings); !bytes.Equal(again, plain) {
		t.Fatalf("dropping the flag did not restore the settings\n%s\nwant\n%s", again, plain)
	}
	install("--exempt-command-arg", pushArg)
	if err := runHooksInstall([]string{"--runtime", "claude-code", "--settings", settings, "--remove"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadFile(settings); strings.Contains(string(left), "pre-tool-use-bash") {
		t.Fatalf("--remove left the entry: %s", left)
	}
}

// A malformed glob is refused by hooks-install, which writes nothing, and by the
// hook itself, which exits non-zero (1: never the blocking 2) naming the entry.
func TestExemptCommandRefusesMalformedGlobs(t *testing.T) {
	for name, glob := range malformedExemptGlobs {
		settings := filepath.Join(t.TempDir(), "settings.json")
		args := []string{"--runtime", "claude-code", "--settings", settings, "--socket", "/run/gk/id.sock", "--state-dir", "/var/cache/gk", "--binary", "/opt/gk/gatekeeper", "--exempt-command", glob}
		err := runHooksInstall(args, &bytes.Buffer{})
		if err == nil {
			t.Errorf("%s: hooks-install accepted %q", name, glob)
		} else if !strings.Contains(err.Error(), "exempt command") {
			t.Errorf("%s: the error does not name the entry: %v", name, err)
		}
		if _, statErr := os.Stat(settings); !os.IsNotExist(statErr) {
			t.Errorf("%s: hooks-install wrote the settings file", name)
		}

		state := t.TempDir()
		var out, errb bytes.Buffer
		code := runHook([]string{"claude-code", "pre-tool-use-bash", "--state-dir", state, "--socket", "/x", "--exempt-command", glob},
			strings.NewReader(`{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"make build"}}`), &out, &errb)
		if code != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "exempt command") {
			t.Errorf("%s: hook code %d stdout %q stderr %q", name, code, out.String(), errb.String())
		}
		if entries, _ := os.ReadDir(state); len(entries) != 0 {
			t.Errorf("%s: the hook wrote state", name)
		}
	}
}
