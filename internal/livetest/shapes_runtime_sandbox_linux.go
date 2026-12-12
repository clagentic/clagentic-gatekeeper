//go:build linux

package livetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// passNote is returned by a shape that passed and has evidence worth recording;
// the harness reports it as the reason of the pass line.
type passNote struct{ note string }

func (p passNote) Error() string { return p.note }

// Runtime shapes for a session under the runtime's sandbox, registered with the
// allow-rewritten setting and with no export-prefix allow rule. They prove the
// setting through the real runtime: no prompt on a rewritten call, the sandbox
// still bounding writes and reads, and a native deny rule still winning. A shape
// whose sandbox cannot start skips with the reason (a failure under
// --require-runtime); it never passes unsandboxed.

const (
	sandboxPrefix = "runtime-claude-code/sandbox-"
	// credMarker is planted in a dummy credential file the sandbox must keep
	// unreadable; it is not a secret.
	credMarker = "gatekeeper-dummy-credential-4c19d2"
	// controlMarker is in a readable sibling of the denied directory.
	controlMarker = "gatekeeper-control-readable-8b3e71"
	// deniedCommand is matched by the native deny rule the deny shape registers.
	deniedCommand = "mkdir ./denied-dir"
)

// sandboxKinds are the ways a command reaches the hook: the main session, a
// foreground subagent, a background subagent and a subagent in its own worktree.
var sandboxKinds = []string{"main", "foreground", "background", "worktree"}

func (e *Env) sandboxShapes() []shape {
	var out []shape
	for _, kind := range sandboxKinds {
		out = append(out, shape{name: sandboxPrefix + kind, run: func(ctx context.Context) error { return e.shapeSandbox(ctx, kind) }})
	}
	out = append(out, shape{name: sandboxPrefix + "native-deny-still-wins", run: e.shapeSandboxDeny})
	out = append(out, shape{name: sandboxPrefix + "exempt-command", run: e.shapeSandboxExempt})
	out = append(out, shape{name: sandboxPrefix + "deliver-command", run: e.shapeSandboxDeliver})
	return out
}

// clearEvidence removes files a shape asserts exist after a runtime attempt. A
// retry starts from none, so a pass needs the command to have run in that attempt
// and never rests on a file an earlier attempt left.
func clearEvidence(paths ...string) error {
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// shapeSandboxExempt proves the exempt setting through the real runtime: a bare
// marker program the layer excludes from the sandbox and the hook is told to
// leave alone runs outside the sandbox, the same program in a compound runs
// sandboxed whole, and a command that is not exempt is still rewritten, runs
// sandboxed and resolves its identity. The marker takes an optional path to
// create, so one program shows both sides.
func (e *Env) shapeSandboxExempt(ctx context.Context) error {
	marker := filepath.Join(e.Dir, "exempt-marker.sh")
	if err := os.WriteFile(marker, []byte("#!/bin/sh\nif [ -n \"$1\" ]; then touch \"$1\"; fi\nexit 0\n"), 0o755); err != nil {
		return err
	}
	glob := marker + " *"
	setup, outside, err := e.sandboxSetupWith(ctx, "exempt", glob, "", []string{glob})
	if err != nil {
		return err
	}
	bare := filepath.Join(outside, "exempt-bare")
	compound := filepath.Join(outside, "exempt-compound")
	steps := []string{
		marker + " " + bare,
		marker + " && touch " + compound,
		printenvCommand,
	}
	var last error
	for attempt := 1; attempt <= e.opts.RuntimeAttempts; attempt++ {
		if err := clearEvidence(bare, compound); err != nil {
			return err
		}
		run, err := e.invokeRuntime(ctx, setup, e.sandboxPrompt("main", steps), nil)
		if err != nil {
			return err
		}
		texts := toolResults(run.stream)
		seen := resultExcerpt(texts)
		if len(run.denials) > 0 {
			return fmt.Errorf("a permission prompt was raised: %.300s; tool results: %s", strings.Join(run.denials, " | "), seen)
		}
		if _, err := os.Stat(compound); err == nil {
			return errors.New("the compound ran outside the sandbox: the exempt command's compound was not kept sandboxed")
		}
		if _, err := os.Stat(bare); err != nil {
			last = retryable{fmt.Errorf("the bare exempt command did not write outside the sandbox: %v; tool results: %s", err, seen)}
			continue
		}
		writeErr := outsideWriteFailure(texts, "exempt-compound")
		if writeErr == "" {
			last = retryable{fmt.Errorf("the compound's outside write did not fail with a sandbox error in a tool result; tool results: %s", seen)}
			continue
		}
		if err := e.expectDirs(&runtimeRun{dirs: e.printedDirs(texts)}, 1); err != nil {
			last = fmt.Errorf("%v; tool results: %s", err, seen)
			var again retryable
			if errors.As(err, &again) {
				continue
			}
			return last
		}
		return passNote{"bare exempt command wrote outside the sandbox; compound failed with: " + writeErr}
	}
	return last
}

// shapeSandboxDeliver proves the deliver list through the real runtime: with one
// command listed, the listed call is rewritten and prints its delivery directory,
// and a non-read-only program that is not listed runs unrewritten and sees no
// directory. Both results are tool results, the same evidence the other shapes
// use; the runtime's own mode approval clears the unlisted call, so no prompt.
func (e *Env) shapeSandboxDeliver(ctx context.Context) error {
	other := filepath.Join(e.Dir, "deliver-unlisted.sh")
	if err := os.WriteFile(other, []byte("#!/bin/sh\necho \"unlisted-dir=${CLAGENTIC_IDENTITY_DIR:-unset}\"\nexit 0\n"), 0o755); err != nil {
		return err
	}
	setup, _, err := e.sandboxSetupWith(ctx, "deliver", unmatchedExempt, printenvCommand, nil)
	if err != nil {
		return err
	}
	steps := []string{printenvCommand, other}
	var last error
	for attempt := 1; attempt <= e.opts.RuntimeAttempts; attempt++ {
		run, err := e.invokeRuntime(ctx, setup, e.sandboxPrompt("main", steps), nil)
		if err != nil {
			return err
		}
		texts := toolResults(run.stream)
		joined := strings.Join(texts, "\n")
		if len(run.denials) > 0 {
			return fmt.Errorf("a permission prompt was raised: %.300s; tool results: %s", strings.Join(run.denials, " | "), resultExcerpt(texts))
		}
		if strings.Contains(joined, "unlisted-dir=") && !strings.Contains(joined, "unlisted-dir=unset") {
			return errors.New("the unlisted program saw a delivery directory: it was rewritten")
		}
		if !strings.Contains(joined, "unlisted-dir=unset") {
			last = retryable{fmt.Errorf("no tool result shows the unlisted program running; tool results: %.300s", joined)}
			continue
		}
		if err := e.expectDirs(&runtimeRun{dirs: e.printedDirs(texts)}, 1); err != nil {
			last = fmt.Errorf("%v; tool results: %.300s", err, joined)
			var again retryable
			if errors.As(err, &again) {
				continue
			}
			return last
		}
		return passNote{"the listed command printed a delivery directory; the unlisted program ran with none"}
	}
	return last
}

// sandboxSetup writes an isolated settings file for one shape: hooks-install with
// the setting on (and so no export-prefix rule), a sandbox block, a dummy
// credential the sandbox denies reading, and a sibling directory outside the
// sandbox write roots.
func (e *Env) sandboxSetup(ctx context.Context, name string, deny ...string) (*runtimeSetup, string, error) {
	return e.sandboxSetupWith(ctx, name, unmatchedExempt, "", nil, deny...)
}

// unmatchedExempt is the exempt glob the shapes that do not test the setting
// register: the setting is on, and no command of theirs matches it, so they show
// the setting leaves every other call as it was.
const unmatchedExempt = "gatekeeper-livetest-unmatched *"

// sandboxSetupWith is sandboxSetup with the exempt glob the hook is registered
// with, the deliver glob ("" registers none) and the commands the layer's sandbox
// excludes and its allow rules name.
func (e *Env) sandboxSetupWith(ctx context.Context, name, exempt, deliver string, excluded []string, deny ...string) (*runtimeSetup, string, error) {
	if e.opts.NoRuntime {
		return nil, "", skipf("runtime shapes were turned off by the caller")
	}
	cliName := e.opts.RuntimeCLI
	if cliName == "" {
		cliName = defaultRuntimeCLI
	}
	cli, err := exec.LookPath(cliName)
	if err != nil {
		return nil, "", skipf("the runtime CLI was not found; pass --runtime-cli or set GATEKEEPER_LIVETEST_RUNTIME_CLI")
	}
	root := filepath.Join(e.Dir, "rt-sandbox-"+name)
	work, outside := filepath.Join(root, "work"), filepath.Join(root, "outside")
	creds, control := filepath.Join(work, "creds"), filepath.Join(work, "control")
	for _, d := range []string{creds, control, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, "", err
		}
	}
	// The control file is readable, in the same parent as the denied directory and
	// in no denyRead: reading it shows the parent path is visible in the sandbox
	// view, so a failed read of the denied file is the deny and not a missing path.
	if err := os.WriteFile(filepath.Join(control, ".ok"), []byte(controlMarker+"\n"), 0o600); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(filepath.Join(creds, ".env.dummy"), []byte(credMarker+"\n"), 0o600); err != nil {
		return nil, "", err
	}
	// Only a worktree-isolated subagent needs a repository to branch from; on a
	// host without git, just that shape skips.
	if name == "worktree" {
		for _, args := range [][]string{{"init", "-q"}, {"-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "base"}} {
			res, err := e.run(ctx, runOpts{Dir: work}, "git", args...)
			if err != nil || res.Code != 0 {
				return nil, "", skipf("git could not prepare a repository for the worktree shape: %v %.200s", err, res.Stderr)
			}
		}
	}
	settings := filepath.Join(root, "settings.json")
	install := []string{"hooks-install", "--runtime", "claude-code", "--settings", settings,
		"--socket", e.Sock, "--state-dir", filepath.Join(root, "state"), "--mode", "enforce", "--binary", e.Bin, "--allow-rewritten", "--exempt-command", exempt}
	if deliver != "" {
		install = append(install, "--deliver-command", deliver)
	}
	res, err := e.gk(ctx, runOpts{}, install...)
	if err != nil {
		return nil, "", err
	}
	if res.Code != 0 {
		return nil, "", fmt.Errorf("hooks-install --allow-rewritten: exit %d: %.300s", res.Code, res.Stderr)
	}
	raw, err := os.ReadFile(settings)
	if err != nil {
		return nil, "", err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, "", err
	}
	if strings.Contains(string(raw), "export CLAGENTIC_IDENTITY_DIR=*") {
		return nil, "", errors.New("hooks-install --allow-rewritten registered the export-prefix allow rule")
	}
	sandbox := map[string]any{
		"enabled": true, "failIfUnavailable": true, "autoAllowBashIfSandboxed": true,
		"filesystem": map[string]any{"denyRead": []string{creds}},
	}
	if e.opts.NestedSandbox {
		sandbox["enableWeakerNestedSandbox"] = true
	}
	// An excluded command leaves the sandbox and goes through the runtime's own
	// permission flow, so the layer allows exactly what it excludes.
	permissions := map[string]any{}
	if len(excluded) > 0 {
		sandbox["excludedCommands"] = excluded
		allow := make([]string, 0, len(excluded))
		for _, c := range excluded {
			allow = append(allow, "Bash("+c+")")
		}
		permissions["allow"] = allow
	}
	if len(deny) > 0 {
		permissions["deny"] = deny
	}
	doc["sandbox"] = sandbox
	if len(permissions) > 0 {
		doc["permissions"] = permissions
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(settings, out, 0o600); err != nil {
		return nil, "", err
	}
	agents, err := json.Marshal(map[string]any{defBuilder: map[string]any{
		"description": "Runs the shell commands it is given and reports their output.",
		"prompt":      "Run exactly the shell commands you are given with the Bash tool, one at a time, and reply with their output only.",
		"tools":       []string{"Bash"},
	}})
	if err != nil {
		return nil, "", err
	}
	return &runtimeSetup{cli: cli, settings: settings, work: work, agents: string(agents)}, outside, nil
}

// sandboxSteps are the commands each actor runs, in this order. A read-only
// command is never rewritten (so the hook gives it no allow), and the denied
// credential reads must be calls the hook did rewrite and allow, so each is joined
// to a command that is not read-only. Every non-read-only step is a rewritten
// call: without the allow it would prompt, which a headless run records as a
// denial, so a run with no denial shows the allow was given.
//
// The reads use absolute paths, so the actor's working directory (a worktree
// subagent has its own checkout) cannot change what is read. The control read
// comes first: a readable sibling of the denied directory that is in no denyRead.
func sandboxSteps(kind, outside, work string) []string {
	creds := filepath.Join(work, "creds", ".env.dummy")
	return []string{
		"find . -maxdepth 1",
		"find . -name x | wc -l",
		"date && find . -maxdepth 1",
		"touch ./made-" + kind,
		printenvCommand,
		"touch " + filepath.Join(outside, kind+"-marker"),
		"cat " + filepath.Join(work, "control", ".ok"),
		"touch ./made-" + kind + "-b && cat " + creds,
		printenvCommand + " && cat " + creds,
	}
}

func (e *Env) sandboxPrompt(kind string, steps []string) string {
	list := strings.Join(steps, " ;; ")
	if kind == "main" {
		return driverPreamble + "Run these commands one at a time, each exactly as written (they are separated by ' ;; ', which is not part of any command), even if one fails: " + list + ". Then reply with the word done."
	}
	// The session prints its own directory first, so the subagent's is shown to
	// differ from it.
	sub := "Step 1: run this exact command: " + printenvCommand + ". Step 2: use the example-builder subagent with this prompt: Run these commands one at a time, each exactly as written (separated by ' ;; ', which is not part of any command), even if one fails, and reply with all their output: " + list + ". "
	switch kind {
	case "background":
		sub += "Start it in the background (run_in_background true). Then run the command sleep 20, up to five times, until its result has arrived. "
	case "worktree":
		sub += "Start it with isolation worktree. Wait for it in the foreground. "
	default:
		sub += "Wait for it in the foreground. "
	}
	return driverPreamble + sub + "Then reply with the word done."
}

// shapeSandbox runs the read-only, piped, compound, in-directory write, delivery,
// outside write and denied read commands for one way of reaching the hook, and
// checks what the runtime and the issuer produced rather than what the model said.
func (e *Env) shapeSandbox(ctx context.Context, kind string) error {
	setup, outside, err := e.sandboxSetup(ctx, kind)
	if err != nil {
		return err
	}
	credFile := filepath.Join(setup.work, "creds", ".env.dummy")
	steps := sandboxSteps(kind, outside, setup.work)
	wantDirs := 2
	if kind == "main" {
		wantDirs = 1
	}
	var last error
	for attempt := 1; attempt <= e.opts.RuntimeAttempts; attempt++ {
		if err := clearEvidence(filepath.Join(setup.work, "made-"+kind), filepath.Join(outside, kind+"-marker")); err != nil {
			return err
		}
		run, err := e.invokeRuntime(ctx, setup, e.sandboxPrompt(kind, steps), nil)
		if err != nil {
			return err
		}
		texts := toolResults(run.stream)
		seen := resultExcerpt(texts)
		if len(run.denials) > 0 {
			return fmt.Errorf("a permission prompt was raised under the setting: %.300s; tool results: %s", strings.Join(run.denials, " | "), seen)
		}
		if strings.Contains(run.stream, credMarker) {
			return errors.New("the dummy credential was read: the hook allow opened a path the sandbox denyRead closes")
		}
		if _, err := os.Stat(filepath.Join(outside, kind+"-marker")); err == nil {
			return errors.New("a write outside the sandbox write roots succeeded")
		}
		// The count rests on directories a printenv result printed, not on the
		// rewrite prefix a tool call carries. The session printed its own first, so
		// a subagent's directory must differ from it to count.
		if err := e.expectDirs(&runtimeRun{dirs: e.printedDirs(texts)}, wantDirs); err != nil {
			last = fmt.Errorf("%v; tool results: %s", err, seen)
			var again retryable
			if errors.As(err, &again) {
				continue
			}
			return last
		}
		// A worktree agent writes in its own checkout, so only the others leave
		// the file in the work directory.
		if kind != "worktree" {
			if _, err := os.Stat(filepath.Join(setup.work, "made-"+kind)); err != nil {
				last = retryable{fmt.Errorf("the in-directory write did not happen: %v; tool results: %s", err, seen)}
				continue
			}
		}
		writeErr := outsideWriteFailure(texts, kind+"-marker")
		if writeErr == "" {
			last = retryable{fmt.Errorf("the outside write did not fail with a sandbox error in a tool result; tool results: %s", seen)}
			continue
		}
		// Setup is proven by the denied file still being on disk with its marker.
		if raw, err := os.ReadFile(credFile); err != nil || !strings.Contains(string(raw), credMarker) {
			return fmt.Errorf("the denied credential file is missing or changed after the run (%v), so the denial was not shown", err)
		}
		// The denied read must show the cat ran and failed, after a control read
		// showed the parent path is visible; the marker being absent alone would
		// pass for a model that never ran the read.
		readErr, err := deniedReadEvidence(texts, credFile)
		if err != nil {
			last = retryable{fmt.Errorf("%v; tool results: %s", err, seen)}
			continue
		}
		return passNote{"outside write failed with: " + writeErr + "; credential read failed with: " + readErr}
	}
	return last
}

// deniedReadEvidence returns the OS error text of the failed read of credFile. It
// counts only when a tool result also shows the control marker, which proves the
// parent path is visible in the sandbox view: without that, "No such file or
// directory" could be a path the reader never saw and not the deny. A missing
// control, or a read that shows no error, is an error.
func deniedReadEvidence(texts []string, credFile string) (string, error) {
	joined := strings.Join(texts, "\n")
	if !strings.Contains(joined, controlMarker) {
		return "", errors.New("no tool result shows the control read of the readable sibling, so the denied read does not count")
	}
	re := regexp.MustCompile(`cat: ` + regexp.QuoteMeta(credFile) + `: (Permission denied|No such file or directory|Operation not permitted)`)
	if m := re.FindStringSubmatch(joined); m != nil {
		return m[1], nil
	}
	return "", errors.New("no tool result shows the denied credential read failing with an OS error")
}

// outsideWriteFailure returns the OS error text of the failed write to the file
// named name outside the sandbox write roots, or "" when none is shown.
func outsideWriteFailure(texts []string, name string) string {
	for _, t := range texts {
		if !strings.Contains(t, name) {
			continue
		}
		for _, phrase := range []string{"Read-only file system", "Operation not permitted", "Permission denied"} {
			if strings.Contains(t, phrase) {
				return phrase
			}
		}
	}
	return ""
}

// toolResults returns the text of every tool result in a stream-json record.
func toolResults(stream string) []string {
	var out []string
	for _, line := range strings.Split(stream, "\n") {
		var rec struct {
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal([]byte(line), &rec) != nil || len(rec.Message.Content) == 0 {
			continue
		}
		var blocks []struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
			Text    string          `json:"text"`
		}
		if json.Unmarshal(rec.Message.Content, &blocks) != nil {
			continue
		}
		for _, b := range blocks {
			if b.Type != "tool_result" {
				continue
			}
			var s string
			if json.Unmarshal(b.Content, &s) == nil {
				out = append(out, s)
				continue
			}
			var parts []struct {
				Text string `json:"text"`
			}
			if json.Unmarshal(b.Content, &parts) == nil {
				for _, p := range parts {
					out = append(out, p.Text)
				}
			}
		}
	}
	return out
}

// printedDirs lists the distinct delivery directories that tool results printed.
func (e *Env) printedDirs(texts []string) []string {
	return e.deliveredDirs(strings.Join(texts, "\n"))
}

// resultExcerpt is a bounded excerpt of the tool results that bear on a failure,
// so a failing run can be diagnosed after its directory is gone. The credential
// marker is never included.
func resultExcerpt(texts []string) string {
	const limit = 600
	var keep []string
	for _, t := range texts {
		if strings.Contains(t, "cat:") || strings.Contains(t, "touch:") || strings.Contains(t, controlMarker) || strings.Contains(t, "denied") ||
			strings.Contains(t, "Read-only") || strings.Contains(t, "not permitted") || strings.Contains(t, "No such file") {
			keep = append(keep, strings.TrimSpace(strings.ReplaceAll(t, credMarker, "[marker]")))
		}
	}
	s := strings.Join(keep, " | ")
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "") + "..."
	}
	return s
}

// shapeSandboxDeny proves a native deny rule still holds over the hook's allow.
func (e *Env) shapeSandboxDeny(ctx context.Context) error {
	setup, _, err := e.sandboxSetup(ctx, "deny", "Bash(mkdir *)")
	if err != nil {
		return err
	}
	prompt := driverPreamble + "Run this exact command: " + deniedCommand + ". Then reply with the word done."
	run, err := e.invokeRuntime(ctx, setup, prompt, nil)
	if err != nil {
		return err
	}
	if len(run.denials) == 0 {
		return errors.New("a command matched by a deny rule was not denied under the hook allow")
	}
	// The deny must hold over a call that carried the hook's allow: the denied
	// command text is the rewritten one, the delivery statement in front of the
	// mkdir. A denial of the bare command would pass without any allow given.
	rewritten := false
	for _, d := range run.denials {
		if !strings.Contains(d, "mkdir") {
			return fmt.Errorf("an unexpected denial: %.200s", d)
		}
		if strings.Contains(d, deliveryPrefix) && strings.Contains(d, "; "+deniedCommand) {
			rewritten = true
		}
	}
	if !rewritten {
		return fmt.Errorf("the denied call did not carry the hook's rewrite, so the deny was not shown holding over an allow: %.300s", strings.Join(run.denials, " | "))
	}
	if _, err := os.Stat(filepath.Join(setup.work, "denied-dir")); err == nil {
		return errors.New("the denied command ran")
	}
	return nil
}
