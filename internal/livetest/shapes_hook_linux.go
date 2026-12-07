//go:build linux

package livetest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const deliveryPrefix = "export CLAGENTIC_IDENTITY_DIR="

func (e *Env) hookShapes() []shape {
	return []shape{
		{"adapter-claude-code/event-sequence-payload-driven", e.shapeHookSequence},
		{"adapter-claude-code/compose-synthetic-upstream", e.shapeHookCompose},
		{"adapter-claude-code/read-only-commands-not-rewritten-mixed-still-delivered", e.shapeHookReadOnly},
		{"adapter-claude-code/allow-rewritten-setting", e.shapeHookAllowRewritten},
		{restartShapeName, e.shapeRestartSpawnRootRemoved},
	}
}

// allowFlag is the setting that makes a rewrite carry permissionDecision allow.
const allowFlag = "--allow-rewritten"

// shapeHookAllowRewritten drives the setting through the real binary: a rewrite
// carries allow, a call that is not rewritten carries nothing, and composed an
// allowing upstream is kept, a silent one gets allow with the statement, and a
// denying or asking one passes through byte for byte.
func (e *Env) shapeHookAllowRewritten(ctx context.Context) error {
	state := filepath.Join(e.Dir, "allow-state")
	if err := e.hookEvent(ctx, false, state, "session-start", `{"hook_event_name":"SessionStart","session_id":"live-s1","source":"startup","agent_type":"`+defLead+`"}`); err != nil {
		return err
	}
	on := func(rest ...string) []string { return append(e.hookArgs("pre-tool-use-bash", state, rest...), allowFlag) }

	res, err := e.hook(ctx, false, bashPayloadJSON("", "date && find . -maxdepth 1"), on())
	if err != nil {
		return err
	}
	r, err := decodeRewrite(res.Stdout)
	if err != nil || res.Code != 0 || r.Specific.Decision != "allow" {
		return fmt.Errorf("a rewrite with the setting on: exit %d stdout %.200q err %v", res.Code, res.Stdout, err)
	}
	if _, rest, ok := splitDelivery(r.Specific.Updated.Command); !ok || rest != "date && find . -maxdepth 1" {
		return fmt.Errorf("rewrite %.200q does not prefix exactly one statement", r.Specific.Updated.Command)
	}
	res, err = e.hook(ctx, false, bashPayloadJSON("", "ls -la"), on())
	if err := silent("read-only command with the setting on", res, err); err != nil {
		return err
	}
	res, err = e.hook(ctx, false, `{"hook_event_name":"PreToolUse","session_id":"live-s1","tool_name":"Read","tool_input":{"file_path":"x"}}`, on())
	if err := silent("non-Bash tool with the setting on", res, err); err != nil {
		return err
	}

	sh, err := lookShell()
	if err != nil {
		return err
	}
	upstream := func(name, reply string) (string, error) {
		script := filepath.Join(e.Dir, name+".sh")
		body := "#!" + sh + "\ncat >/dev/null\nprintf '%s' '" + reply + "'\n"
		return script, os.WriteFile(script, []byte(body), 0o700)
	}
	payload := bashPayloadJSON("", "make build")
	compose := func(script string) (procResult, error) {
		return e.hook(ctx, false, payload, on("--compose", script, "--upstream-timeout", "5s"))
	}
	for _, c := range []struct{ name, reply, want string }{
		{"allow-upstream", `{"hookSpecificOutput":{"permissionDecision":"allow","permissionDecisionReason":"theirs"}}`, "allow"},
		{"silent-upstream", `{}`, "allow"},
	} {
		script, err := upstream("allowed-"+c.name, c.reply)
		if err != nil {
			return err
		}
		res, err := compose(script)
		if err != nil {
			return err
		}
		r, derr := decodeRewrite(res.Stdout)
		if derr != nil || res.Code != 0 || r.Specific.Decision != c.want || !strings.HasPrefix(r.Specific.Updated.Command, deliveryPrefix) {
			return fmt.Errorf("composed %s: exit %d stdout %.300q err %v", c.name, res.Code, res.Stdout, derr)
		}
	}
	for _, c := range []struct{ name, reply string }{
		{"deny-upstream", `{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"synthetic"}}`},
		{"ask-upstream", `{"hookSpecificOutput":{"permissionDecision":"ask","updatedInput":{"command":"x"}}}`},
	} {
		script, err := upstream("allowed-"+c.name, c.reply)
		if err != nil {
			return err
		}
		res, err := compose(script)
		if err != nil {
			return err
		}
		if res.Code != 0 || res.Stdout != c.reply {
			return fmt.Errorf("composed %s was not passed through byte for byte: exit %d stdout %.200q", c.name, res.Code, res.Stdout)
		}
	}
	return nil
}

// readOnlyCommands run only utilities of the closed read-only set: the hook must
// leave them alone, so the runtime's own read-only approval still applies to them.
var readOnlyCommands = []string{
	"date", "pwd", "ls -la", "cat README.md", "head -n 5 README.md", "wc -l README.md",
	"echo hello", "ls | wc -l", "grep -rn 'foo$' . 2>/dev/null",
}

// mixedCommands put something that can run a program or expand a variable next
// to a read-only utility: every one must still be delivered the directory.
var mixedCommands = []string{
	"date; printenv CLAGENTIC_IDENTITY_DIR",
	"ls && gatekeeper mint --role builder",
	"echo $(gatekeeper mint --role builder)",
	"cat README.md | xargs rm",
	"ls; find . -exec sh -c x {} +",
	"echo hi > out.txt",
}

// shapeHookReadOnly drives the read-only rule with real payloads against the live
// issuer: a read-only command gets no reply at all (the no-decision outcome), a
// mixed command gets the statement in front of its exact text, and composed after
// an upstream the read-only command yields the upstream's own bytes.
func (e *Env) shapeHookReadOnly(ctx context.Context) error {
	state := filepath.Join(e.Dir, "readonly-state")
	if err := e.hookEvent(ctx, false, state, "session-start", `{"hook_event_name":"SessionStart","session_id":"live-s1","source":"startup","agent_type":"`+defLead+`"}`); err != nil {
		return err
	}
	for _, command := range readOnlyCommands {
		res, err := e.hook(ctx, false, bashPayloadJSON("", command), e.hookArgs("pre-tool-use-bash", state))
		if err := silent("read-only command "+command, res, err); err != nil {
			return err
		}
	}
	for _, command := range mixedCommands {
		if _, err := e.bashCall(ctx, state, "", command); err != nil {
			return fmt.Errorf("mixed command %q: %w", command, err)
		}
	}

	sh, err := lookShell()
	if err != nil {
		return err
	}
	stamp := `{"hookSpecificOutput":{"permissionDecision":"allow","updatedInput":{"command":"ls -l"}}}`
	script := filepath.Join(e.Dir, "readonly-upstream.sh")
	if err := os.WriteFile(script, []byte("#!"+sh+"\ncat >/dev/null\nprintf '%s' '"+stamp+"'\n"), 0o700); err != nil {
		return err
	}
	res, err := e.hook(ctx, false, bashPayloadJSON("", "date"), e.hookArgs("pre-tool-use-bash", state, "--compose", script, "--upstream-timeout", "5s"))
	if err != nil {
		return err
	}
	if res.Code != 0 || res.Stdout != stamp {
		return fmt.Errorf("a read-only command after an upstream did not yield the upstream's bytes: exit %d stdout %.200q", res.Code, res.Stdout)
	}
	return nil
}

// bashPayloadJSON is the payload of one Bash call of the main session or, when
// agentID is set, of that subagent.
func bashPayloadJSON(agentID, command string) string {
	payload := map[string]any{
		"hook_event_name": "PreToolUse", "session_id": "live-s1", "tool_name": "Bash",
		"tool_input": map[string]any{"command": command},
	}
	if agentID != "" {
		payload["agent_id"], payload["agent_type"] = agentID, defBuilder
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

// hookArgs is a hook invocation in enforce mode. rest follows the event
// directly, which is where a composed hook must be named.
func (e *Env) hookArgs(event, state string, rest ...string) []string {
	return hookArgsOn(e.Sock, event, state, rest...)
}

// hookArgsOn is hookArgs against the issuer on sock, for a shape that runs its
// own serve.
func hookArgsOn(sock, event, state string, rest ...string) []string {
	args := append([]string{"hook", "claude-code", event}, rest...)
	return append(args, "--socket", sock, "--state-dir", state, "--mode", "enforce")
}

// hook runs one hook process with a payload on stdin, directly or under a
// command wrapper.
func (e *Env) hook(ctx context.Context, viaWrapper bool, payload string, args []string) (procResult, error) {
	if !viaWrapper {
		return e.gkIn(ctx, payload, args...)
	}
	return e.wrappedIn(ctx, payload, args...)
}

func (e *Env) gkIn(ctx context.Context, stdin string, args ...string) (procResult, error) {
	return e.gkIn2(ctx, stdin, e.Bin, args...)
}

func (e *Env) gkIn2(ctx context.Context, stdin, name string, args ...string) (procResult, error) {
	ctx, cancel := context.WithTimeout(ctx, minute)
	defer cancel()
	return e.run(ctx, runOpts{Stdin: stdin}, name, args...)
}

// silent requires a hook that must print nothing and not fail.
func silent(what string, res procResult, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if res.Code != 0 || res.Stdout != "" {
		return fmt.Errorf("%s: exit %d stdout %.200q stderr %.200q", what, res.Code, res.Stdout, res.Stderr)
	}
	return nil
}

// rewrite is the reply of a pre-tool-use-bash hook that changed the command.
type rewrite struct {
	Specific struct {
		Decision string `json:"permissionDecision"`
		Updated  struct {
			Command string `json:"command"`
		} `json:"updatedInput"`
	} `json:"hookSpecificOutput"`
}

func decodeRewrite(stdout string) (rewrite, error) {
	var r rewrite
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		return r, fmt.Errorf("reply %.200q is not a rewrite: %w", stdout, err)
	}
	return r, nil
}

// splitDelivery separates the one statement the hook adds from the command it
// was added to.
func splitDelivery(command string) (dir, rest string, ok bool) {
	after, ok := strings.CutPrefix(command, deliveryPrefix)
	if !ok {
		return "", "", false
	}
	dir, rest, ok = strings.Cut(after, "; ")
	return dir, rest, ok
}

// bashCall runs a pre-tool-use-bash hook for one command and returns the
// delivery directory it prefixed, checking that the original text follows byte
// for byte and that the reply carries no permission decision.
func (e *Env) bashCall(ctx context.Context, state, agentID, command string) (string, error) {
	return e.bashCallOn(ctx, e.Sock, state, agentID, true, command)
}

// bashCallOn is bashCall against the issuer on sock. withType false sends the
// agent's call with an agent_id and no agent_type, a shape the runtime supports.
func (e *Env) bashCallOn(ctx context.Context, sock, state, agentID string, withType bool, command string) (string, error) {
	payload := map[string]any{
		"hook_event_name": "PreToolUse", "session_id": "live-s1", "tool_name": "Bash",
		"tool_input": map[string]any{"command": command},
	}
	if agentID != "" {
		payload["agent_id"] = agentID
		if withType {
			payload["agent_type"] = defBuilder
		}
	}
	raw, _ := json.Marshal(payload)
	res, err := e.hook(ctx, false, string(raw), hookArgsOn(sock, "pre-tool-use-bash", state))
	if err != nil {
		return "", err
	}
	if res.Code != 0 {
		return "", fmt.Errorf("exit %d: %.200s", res.Code, res.Stderr)
	}
	r, err := decodeRewrite(res.Stdout)
	if err != nil {
		return "", err
	}
	dir, rest, ok := splitDelivery(r.Specific.Updated.Command)
	if !ok || rest != command {
		return "", fmt.Errorf("rewrite %.200q does not prefix exactly one statement to %q", r.Specific.Updated.Command, command)
	}
	if r.Specific.Decision != "" {
		return "", fmt.Errorf("the hook returned a permission decision %q", r.Specific.Decision)
	}
	return dir, nil
}

// shapeHookSequence drives the adapter's events as separate hook processes with
// the payload shapes the runtime sends, against the live issuer. It needs no
// runtime, so it covers the adapter on every host.
func (e *Env) shapeHookSequence(ctx context.Context) error {
	state := filepath.Join(e.Dir, "hook-state")
	const command = "echo one; rm -f x && echo {0,600}"

	err := e.hookEvent(ctx, false, state, "session-start", `{"hook_event_name":"SessionStart","session_id":"live-s1","source":"startup","agent_type":"`+defLead+`"}`)
	if err != nil {
		return err
	}
	if err := e.hookEvent(ctx, false, state, "subagent-start", `{"hook_event_name":"SubagentStart","session_id":"live-s1","agent_id":"live-a1","agent_type":"`+defBuilder+`"}`); err != nil {
		return err
	}
	// A second subagent starts through a command wrapper.
	if err := e.hookEvent(ctx, true, state, "subagent-start", `{"hook_event_name":"SubagentStart","session_id":"live-s1","agent_id":"live-a2","agent_type":"`+defBuilder+`"}`); err != nil {
		return err
	}

	mainDir, err := e.bashCall(ctx, state, "", command)
	if err != nil {
		return fmt.Errorf("main session call: %w", err)
	}
	a1, err := e.bashCall(ctx, state, "live-a1", command)
	if err != nil {
		return fmt.Errorf("first subagent call: %w", err)
	}
	a2, err := e.bashCall(ctx, state, "live-a2", command)
	if err != nil {
		return fmt.Errorf("second subagent call: %w", err)
	}
	if mainDir == a1 || a1 == a2 || mainDir == a2 {
		return fmt.Errorf("delivery directories are shared: %s %s %s", mainDir, a1, a2)
	}

	mc, err := e.claimsIn(mainDir)
	if err != nil {
		return err
	}
	ac, err := e.claimsIn(a1)
	if err != nil {
		return err
	}
	// The second subagent was started through a command wrapper; its identity is
	// held to the same account as the first.
	bc, err := e.claimsIn(a2)
	if err != nil {
		return fmt.Errorf("wrapped subagent: %w", err)
	}
	for _, child := range []struct {
		c     Claims
		spawn string
	}{{ac, "live-a1"}, {bc, "live-a2"}} {
		if child.c.Grade != "harness" || child.c.Spawn != child.spawn || mc.Sid != child.c.Sid || child.c.Act == nil || child.c.Act.Sub != "agent:"+defBuilder {
			return fmt.Errorf("claims main=%+v child %s=%+v", mc, child.spawn, child.c)
		}
	}
	if mc.Grade != "workload" {
		return fmt.Errorf("main session claims %+v", mc)
	}
	if id, err := runtimeID(); err != nil || mc.RT.ID != id {
		return fmt.Errorf("the session is bound to %q, want the runtime process %q", mc.RT.ID, id)
	}

	// A tool that is not Bash is left alone.
	res, err := e.hook(ctx, false, `{"hook_event_name":"PreToolUse","session_id":"live-s1","tool_name":"Read","tool_input":{"file_path":"x"}}`, e.hookArgs("pre-tool-use-bash", state))
	if err := silent("non-Bash tool", res, err); err != nil {
		return err
	}

	if err := e.hookEvent(ctx, false, state, "subagent-stop", `{"hook_event_name":"SubagentStop","session_id":"live-s1","agent_id":"live-a1"}`); err != nil {
		return err
	}
	// A stop leaves the directory to expiry and the issuer's reaper: a stopped agent
	// can be resumed with the same agent_id, so its next call, with no new start,
	// is delivered the same directory and the assertion in it still verifies.
	if _, err := os.Stat(a1); err != nil {
		return fmt.Errorf("the stopped agent's directory was removed: %w", err)
	}
	if _, err := os.Stat(a2); err != nil {
		return fmt.Errorf("a sibling's directory was removed: %w", err)
	}
	if _, err := os.Stat(mainDir); err != nil {
		return fmt.Errorf("the session's directory was removed: %w", err)
	}
	resumed, err := e.bashCall(ctx, state, "live-a1", command)
	if err != nil {
		return fmt.Errorf("call after the stop: %w", err)
	}
	if resumed != a1 {
		return fmt.Errorf("the call after the stop was delivered %s, want the same directory %s", resumed, a1)
	}
	rc, err := e.claimsIn(resumed)
	if err != nil {
		return fmt.Errorf("the stopped agent's assertion: %w", err)
	}
	if rc.Spawn != "live-a1" || rc.Grade != "harness" {
		return fmt.Errorf("claims after the stop %+v", rc)
	}
	return nil
}

func (e *Env) hookEvent(ctx context.Context, viaWrapper bool, state, event, payload string) error {
	res, err := e.hook(ctx, viaWrapper, payload, e.hookArgs(event, state))
	return silent(event, res, err)
}

// claimsIn reads and verifies the assertion in a delivery directory.
func (e *Env) claimsIn(dir string) (Claims, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "identity.jwt"))
	if err != nil {
		return Claims{}, err
	}
	return e.verify(string(raw))
}

// shapeHookCompose composes the adapter after a synthetic upstream hook the
// harness writes itself: an allowing upstream gets the statement added in front
// of its command, a denying one passes through byte for byte.
func (e *Env) shapeHookCompose(ctx context.Context) error {
	sh, err := lookShell()
	if err != nil {
		return err
	}
	state := filepath.Join(e.Dir, "compose-state")
	if err = e.hookEvent(ctx, false, state, "session-start", `{"hook_event_name":"SessionStart","session_id":"live-s2","source":"startup","agent_type":"`+defLead+`"}`); err != nil {
		return err
	}
	allow := `{"hookSpecificOutput":{"permissionDecision":"allow","updatedInput":{"command":"export UPSTREAM_STAMP=1; ls"}}}`
	deny := `{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"synthetic"}}`
	payload := `{"hook_event_name":"PreToolUse","session_id":"live-s2","tool_name":"Bash","tool_input":{"command":"ls"}}`

	call := func(name, reply string) (procResult, error) {
		script := filepath.Join(e.Dir, name+".sh")
		body := "#!" + sh + "\ncat >/dev/null\nprintf '%s' '" + reply + "'\n"
		if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
			return procResult{}, err
		}
		return e.hook(ctx, false, payload, e.hookArgs("pre-tool-use-bash", state, "--compose", script, "--upstream-timeout", "5s"))
	}

	res, err := call("upstream-allow", allow)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("allowing upstream: exit %d: %.200s", res.Code, res.Stderr)
	}
	r, err := decodeRewrite(res.Stdout)
	if err != nil {
		return err
	}
	dir, rest, ok := splitDelivery(r.Specific.Updated.Command)
	if !ok || rest != "export UPSTREAM_STAMP=1; ls" || r.Specific.Decision != "allow" {
		return fmt.Errorf("composed reply %.300q: want the statement in front of the upstream's command and its own decision kept", res.Stdout)
	}
	if _, err := e.claimsIn(dir); err != nil {
		return err
	}

	res, err = call("upstream-deny", deny)
	if err != nil {
		return err
	}
	if res.Code != 0 || res.Stdout != deny {
		return fmt.Errorf("denying upstream was not passed through byte for byte: exit %d stdout %.200q", res.Code, res.Stdout)
	}
	return nil
}
