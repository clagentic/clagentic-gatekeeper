//go:build linux

package hook

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

func startSession(t *testing.T, h *harness, agentType string) {
	t.Helper()
	p := map[string]any{"hook_event_name": "SessionStart", "session_id": testSession, "source": "startup"}
	if agentType != "" {
		p["agent_type"] = agentType
	}
	if res := h.fire(EventSessionStart, p); len(res.Stdout) != 0 {
		t.Fatalf("session-start printed %q: stdout of a SessionStart hook becomes model context", res.Stdout)
	}
}

func startAgent(t *testing.T, h *harness, id, typ string) {
	t.Helper()
	res := h.fire(EventSubagentStart, map[string]any{"hook_event_name": "SubagentStart", "session_id": testSession, "agent_id": id, "agent_type": typ})
	if len(res.Stdout) != 0 {
		t.Fatalf("subagent-start printed %q", res.Stdout)
	}
}

func TestSessionStartIssuesForTheHarnessAgentNameOnly(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	h.hook.Origin = "agent"
	startSession(t, h, "example-builder")
	got := h.fake.sessionRequests()
	if len(got) != 1 || got[0].Definition != "example-builder" || got[0].Origin != "agent" || got[0].Runtime != nil {
		t.Fatalf("session requests %+v", got)
	}

	h2 := newHarness(t, ModeEnforce)
	startSession(t, h2, "")
	if s := h2.fake.sessionRequests(); len(s) != 1 || s[0].Definition != "" || s[0].Origin != "" {
		t.Fatalf("no harness agent name: %+v", s)
	}
}

func TestAdapterNeverRequestsAHumanGrade(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "example-builder")
	startAgent(t, h, "a1", "example-builder")
	h.fire(EventUserPromptSubmit, map[string]any{"session_id": testSession})
	for _, s := range h.fake.sessionRequests() {
		if s.Origin == "human" {
			t.Fatalf("a request asked for origin human: %+v", s)
		}
	}
}

// A hook configured with origin human sends nothing and logs the one constant
// message; the process adapter refuses before it opens a connection.
func TestOriginHumanIsRefusedLocallyAndNeverSent(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	h.hook.Origin = "human"
	startSession(t, h, "")
	if n := len(h.fake.sessionRequests()); n != 0 {
		t.Fatalf("%d requests left the process", n)
	}
	if !strings.Contains(h.log(), ErrOriginHuman.Error()) {
		t.Fatalf("log %q", h.log())
	}
	if _, err := ProcessAssignment(h.hook.Issuer, "example-builder", "human"); err == nil || err.Error() != ErrOriginHuman.Error() {
		t.Fatalf("got %v", err)
	}
	if n := len(h.fake.sessionRequests()); n != 0 {
		t.Fatalf("the process adapter sent a request: %d", n)
	}
}

func TestSubagentGetsAChildOfTheSessionAndItsOwnDirectory(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	startAgent(t, h, "agent-one", "example-builder")
	children := h.fake.childRequests()
	if len(children) != 1 {
		t.Fatalf("children %+v", children)
	}
	c := children[0]
	if c.AgentID != "agent-one" || c.AgentType != "example-builder" || !strings.HasPrefix(c.ParentToken, "session-token-") {
		t.Fatalf("child request %+v", c)
	}
}

// The reply for a rewritten call carries updatedInput and no permission decision,
// unless the allow-rewritten setting is on, which adds allow and nothing else.
func TestRewriteAddsExactlyOneExportStatementAndKeepsTheCommandByteForByte(t *testing.T) {
	for _, allow := range []bool{false, true} {
		testRewriteExactlyOneStatement(t, allow)
	}
}

func testRewriteExactlyOneStatement(t *testing.T, allow bool) {
	h := newHarness(t, ModeEnforce)
	h.hook.AllowRewritten = allow
	startSession(t, h, "")
	wantDecision := ""
	if allow {
		wantDecision = "allow"
	}
	commands := []string{
		"echo a; make b",
		"make build && make test",
		"cat file | sort | uniq -c",
		"(cd /tmp && ls)",
		"cat <<'EOF'\nrm -rf /tmp/x {0,600}\nEOF",
		`grep -E 'a{1,3}' f; rm -f out; echo "{a..b}" > /dev/null`,
		"VAR=1 env | head",
		"echo $(date) `date`",
	}
	for _, original := range commands {
		res := h.fire(EventPreToolUseBash, bashPayload("", "", original))
		command, out := rewrittenCommand(t, res)
		dir := dirOf(t, command)
		if want := "export " + EnvDir + "=" + dir + "; " + original; command != want {
			t.Errorf("rewritten command\n got %q\nwant %q", command, want)
		}
		if strings.Contains(command, "sh -c") || strings.Contains(command, "bash -c") {
			t.Errorf("a shell wrapper was added: %q", command)
		}
		if strings.Count(command, EnvDir) != strings.Count(original, EnvDir)+1 {
			t.Errorf("more than one delivery statement: %q", command)
		}
		hso := out["hookSpecificOutput"].(map[string]any)
		// The whole reply, byte for byte: with the setting off it is the reply of
		// the build at a79ab19c, and with it on the same bytes plus the one member.
		decisionMember := ""
		if allow {
			decisionMember = `"permissionDecision":"allow",`
		}
		quoted, _ := json.Marshal(command)
		wantBytes := `{"hookSpecificOutput":{"hookEventName":"PreToolUse",` + decisionMember +
			`"updatedInput":{"command":` + string(quoted) + `,"description":"d","run_in_background":false,"timeout":60000}}}`
		if string(res.Stdout) != wantBytes {
			t.Errorf("allow=%v reply bytes\n got %s\nwant %s", allow, res.Stdout, wantBytes)
		}
		got, has := hso["permissionDecision"]
		if has != allow || (allow && got != wantDecision) || hso["hookEventName"] != "PreToolUse" {
			t.Errorf("allow=%v reply %+v", allow, hso)
		}
		updated := hso["updatedInput"].(map[string]any)
		if updated["timeout"] != float64(60000) || updated["run_in_background"] != false || updated["description"] != "d" {
			t.Errorf("tool_input members were lost: %+v", updated)
		}
	}
}

// Every outcome that does not rewrite the call returns nothing at all, so the
// runtime's own permission flow is untouched, with the allow-rewritten setting
// on or off.
func TestUnrewrittenCallsReturnNoPermissionDecision(t *testing.T) {
	for _, allow := range []bool{false, true} {
		testUnrewrittenCalls(t, allow)
	}
}

func testUnrewrittenCalls(t *testing.T, allow bool) {
	h := newHarness(t, ModeEnforce)
	h.hook.AllowRewritten = allow
	cases := map[string]Result{}
	// No session yet.
	cases["no session"] = h.fire(EventPreToolUseBash, bashPayload("", "", programCommand))
	startSession(t, h, "")
	cases["not a bash tool"] = h.fire(EventPreToolUseBash, map[string]any{
		"session_id": testSession, "tool_name": "Read", "tool_input": map[string]any{"file_path": "/x"},
	})
	cases["no command"] = h.fire(EventPreToolUseBash, map[string]any{
		"session_id": testSession, "tool_name": "Bash", "tool_input": map[string]any{},
	})
	cases["command is not a string"] = h.fire(EventPreToolUseBash, map[string]any{
		"session_id": testSession, "tool_name": "Bash", "tool_input": map[string]any{"command": 7},
	})
	cases["read-only command"] = h.fire(EventPreToolUseBash, bashPayload("", "", "ls -la"))
	cases["already delivered"] = h.fire(EventPreToolUseBash, bashPayload("", "", "export "+EnvDir+"=/x; ls"))
	cases["agent without type"] = h.fire(EventPreToolUseBash, map[string]any{
		"session_id": testSession, "tool_name": "Bash", "agent_id": "a1", "tool_input": map[string]any{"command": programCommand},
	})
	cases["unsafe session id"] = h.fire(EventPreToolUseBash, map[string]any{
		"session_id": "../x", "tool_name": "Bash", "tool_input": map[string]any{"command": programCommand},
	})
	for name, res := range cases {
		if len(res.Stdout) != 0 || res.ExitCode != 0 {
			t.Errorf("allow=%v %s: stdout %q exit %d", allow, name, res.Stdout, res.ExitCode)
		}
	}
	if res := h.hook.Handle(EventPreToolUseBash, strings.NewReader("not json")); len(res.Stdout) != 0 || res.ExitCode != 0 {
		t.Errorf("a garbled payload: %+v", res)
	}
	if res := h.hook.Handle("no-such-event", strings.NewReader("{}")); len(res.Stdout) != 0 || res.ExitCode != 0 {
		t.Errorf("an unknown event: %+v", res)
	}
	warn := newHarness(t, ModeWarn)
	warn.hook.AllowRewritten = allow
	startSession(t, warn, "")
	if res := warn.fire(EventPreToolUseBash, bashPayload("", "", programCommand)); len(res.Stdout) != 0 || res.ExitCode != 0 {
		t.Errorf("allow=%v warn mode: %+v", allow, res)
	}
}

// An exempt command is exactly one simple command matching a registered glob: it
// gets no rewrite, no decision and no issuer call. Every other command takes the
// path it takes with no exempt setting, byte for byte apart from the per-call
// directory, whether or not allow-rewritten is on.
func TestExemptCommandIsLeftAloneAndEverythingElseKeepsDelivery(t *testing.T) {
	globs := []string{"tool sub run *", "tool exact"}
	exempt := []string{"tool sub run files a/b.py", "tool sub run", "tool exact", "tool sub run 'quoted arg'"}
	delivered := []string{
		"tool sub run x && touch y", "tool sub run x; rm z", "tool sub run $(id)", "tool sub runner x",
		"X=1 tool sub run x", "tool other", "tool exact x", "tool sub run x | cat", "tool sub run x &",
		"tool sub run x\ntouch y", "tool sub run x > out", "tool sub run x 2>&1", "tool sub run `id`",
		"(tool sub run x)", " tool sub run x", "tool sub run x # c", "tool sub run \"$HOME\"",
	}
	for _, allow := range []bool{false, true} {
		for _, mode := range []Mode{ModeEnforce, ModeWarn} {
			h := newHarness(t, mode)
			h.hook.AllowRewritten, h.hook.ExemptCommands = allow, globs
			startSession(t, h, "")
			base := newHarness(t, mode)
			base.hook.AllowRewritten = allow
			startSession(t, base, "")
			before, _ := h.fake.counts()
			for _, c := range exempt {
				if res := h.fire(EventPreToolUseBash, bashPayload("", "", c)); len(res.Stdout) != 0 || res.ExitCode != 0 {
					t.Errorf("allow=%v %s exempt %q: stdout %q exit %d", allow, mode, c, res.Stdout, res.ExitCode)
				}
			}
			if after, _ := h.fake.counts(); after != before {
				t.Errorf("an exempt command reached the issuer")
			}
			for _, c := range delivered {
				got := h.fire(EventPreToolUseBash, bashPayload("", "", c))
				want := base.fire(EventPreToolUseBash, bashPayload("", "", c))
				if mode == ModeWarn {
					if len(got.Stdout) != 0 || len(want.Stdout) != 0 {
						t.Errorf("warn mode rewrote %q", c)
					}
					continue
				}
				gc, _ := rewrittenCommand(t, got)
				wc, _ := rewrittenCommand(t, want)
				norm := func(res Result, command string) string {
					return strings.ReplaceAll(string(res.Stdout), dirOf(t, command), "D")
				}
				if norm(got, gc) != norm(want, wc) {
					t.Errorf("allow=%v %q\n got %s\nwant %s", allow, c, got.Stdout, want.Stdout)
				}
			}
		}
	}
}

// The decision name of an exempt call is what warn mode captures for it.
func TestExemptCommandRecordsItsDecision(t *testing.T) {
	h := newHarness(t, ModeWarn)
	h.hook.ExemptCommands = []string{"tool sub run *"}
	startSession(t, h, "")
	h.fire(EventPreToolUseBash, bashPayload("", "", "tool sub run x"))
	raw, _ := os.ReadFile(filepath.Join(h.state, "shapes.jsonl"))
	if !strings.Contains(string(raw), DecisionExemptCommand) {
		t.Fatalf("capture %q does not record %q", raw, DecisionExemptCommand)
	}
}

// Composed, an exempt command passes the upstream's reply through unchanged for
// every outcome of the upstream: nothing is added.
func TestExemptCommandPassesTheUpstreamReplyThrough(t *testing.T) {
	for name, body := range map[string]string{
		"allow":   printing(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}`),
		"ask":     printing(`{"hookSpecificOutput":{"permissionDecision":"ask"}}`),
		"deny":    printing(`{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"no"}}`),
		"nothing": "true",
	} {
		for _, allow := range []bool{false, true} {
			h := composedHarness(t, ModeEnforce, body)
			h.hook.AllowRewritten, h.hook.ExemptCommands = allow, []string{"tool sub run *"}
			res := h.fire(EventPreToolUseBash, bashPayload("", "", "tool sub run x"))
			want := ""
			if name != "nothing" {
				want = strings.TrimSpace(strings.TrimPrefix(body, "printf '%s' '"))
				want = strings.TrimSuffix(want, "'")
			}
			if string(res.Stdout) != want || res.ExitCode != 0 {
				t.Errorf("%s allow=%v: stdout %q want %q exit %d", name, allow, res.Stdout, want, res.ExitCode)
			}
		}
	}
}

var pushTemplates = []ExemptTemplate{{Glob: "tool push *", Template: "--identity-dir={dir}"}}

// An exempt call whose glob has a template gets the template appended, rendered
// with the caller's own directory (the session's, or the spawned agent's own), and
// nothing in front. A call that already carries the argument, a bare "--", a
// compound, or no usable identity takes the path it took without a template.
func TestExemptTemplateAppendsTheCallersOwnDirectory(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	h.hook.AllowRewritten, h.hook.ExemptCommands, h.hook.ExemptTemplates = true, []string{"tool push *", "tool other"}, pushTemplates
	startSession(t, h, "")
	startAgent(t, h, "agent-one", "example-builder")
	callerDir := func(agentID, agentType string) string {
		return dirOf(t, mustCommand(t, h.fire(EventPreToolUseBash, bashPayload(agentID, agentType, programCommand))))
	}
	sessionDir, agentDir := callerDir("", ""), callerDir("agent-one", "example-builder")
	if sessionDir == agentDir {
		t.Fatalf("the session and the agent share %q", sessionDir)
	}
	for _, c := range []struct{ agentID, agentType, dir string }{{"", "", sessionDir}, {"agent-one", "example-builder", agentDir}} {
		res := h.fire(EventPreToolUseBash, bashPayload(c.agentID, c.agentType, "tool push --x"))
		want := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow",` +
			`"updatedInput":{"command":"tool push --x --identity-dir=` + c.dir + `","description":"d","run_in_background":false,"timeout":60000}}}`
		if string(res.Stdout) != want {
			t.Errorf("agent %q reply\n got %s\nwant %s", c.agentID, res.Stdout, want)
		}
	}
	for _, command := range []string{
		"tool push --identity-dir=/a", "tool push --identity-dir /a", "tool push -- x", "tool push \"--identity-dir=/a\"",
		"tool other",
	} {
		if res := h.fire(EventPreToolUseBash, bashPayload("", "", command)); len(res.Stdout) != 0 || res.ExitCode != 0 {
			t.Errorf("%q: stdout %q exit %d", command, res.Stdout, res.ExitCode)
		}
	}
	// The compound keeps today's delivery.
	if got := mustCommand(t, h.fire(EventPreToolUseBash, bashPayload("", "", "tool push --x && touch y"))); got != "export "+EnvDir+"="+sessionDir+"; tool push --x && touch y" {
		t.Errorf("compound: %q", got)
	}
	// No usable identity: an unknown session, an expired record.
	other := bashPayload("", "", "tool push --x")
	other["session_id"] = "sess-none"
	if res := h.fire(EventPreToolUseBash, other); len(res.Stdout) != 0 {
		t.Errorf("no session: %q", res.Stdout)
	}
	h.hook.Now = func() time.Time { return time.Now().Add(1000 * time.Hour) }
	if res := h.fire(EventPreToolUseBash, bashPayload("", "", "tool push --x")); len(res.Stdout) != 0 {
		t.Errorf("expired: %q", res.Stdout)
	}
}

func mustCommand(t *testing.T, res Result) string {
	t.Helper()
	command, _ := rewrittenCommand(t, res)
	return command
}

// Warn mode records that it would append and appends nothing; composed, the
// append is merged as a rewrite is, and an upstream ask or deny passes through.
func TestExemptTemplateInWarnAndComposedModes(t *testing.T) {
	w := newHarness(t, ModeWarn)
	w.hook.ExemptCommands, w.hook.ExemptTemplates = []string{"tool push *"}, pushTemplates
	startSession(t, w, "")
	if res := w.fire(EventPreToolUseBash, bashPayload("", "", "tool push --x")); len(res.Stdout) != 0 {
		t.Errorf("warn mode printed %q", res.Stdout)
	}
	if raw, _ := os.ReadFile(filepath.Join(w.state, "shapes.jsonl")); !strings.Contains(string(raw), DecisionWouldAppend) {
		t.Errorf("capture %q does not record %q", raw, DecisionWouldAppend)
	}

	for name, c := range map[string]struct{ body, decision string }{
		"allow":   {printing(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}`), "allow"},
		"nothing": {"true", ""},
		"ask":     {printing(`{"hookSpecificOutput":{"permissionDecision":"ask"}}`), "pass"},
		"deny":    {printing(`{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"no"}}`), "pass"},
	} {
		h := composedHarness(t, ModeEnforce, c.body)
		h.hook.ExemptCommands, h.hook.ExemptTemplates = []string{"tool push *"}, pushTemplates
		res := h.fire(EventPreToolUseBash, bashPayload("", "", "tool push --x"))
		if c.decision == "pass" {
			if want := strings.TrimSuffix(strings.TrimPrefix(c.body, "printf '%s' '"), "'"); string(res.Stdout) != want {
				t.Errorf("%s: stdout %q want %q", name, res.Stdout, want)
			}
			continue
		}
		command, out := rewrittenCommand(t, res)
		if !strings.HasPrefix(command, "tool push --x --identity-dir=/") || strings.Contains(command, "export ") {
			t.Errorf("%s: command %q", name, command)
		}
		if got, _ := out["hookSpecificOutput"].(map[string]any)["permissionDecision"].(string); got != c.decision {
			t.Errorf("%s: decision %q want %q", name, got, c.decision)
		}
	}
}

func TestEveryNonPreToolUseEventPrintsNothing(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "example-builder")
	startAgent(t, h, "a1", "example-builder")
	for _, ev := range []string{EventSubagentStop, EventUserPromptSubmit, EventSessionStart, EventSubagentStart} {
		res := h.fire(ev, map[string]any{"session_id": testSession, "agent_id": "a1", "agent_type": "example-builder"})
		if len(res.Stdout) != 0 || len(res.Stderr) != 0 || res.ExitCode != 0 {
			t.Errorf("%s: %+v", ev, res)
		}
	}
}

func TestTwoConcurrentSubagentsEachGetTheirOwnDirectory(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	startAgent(t, h, "agent-a", "example-builder")
	startAgent(t, h, "agent-b", "example-merger")

	var wg sync.WaitGroup
	dirs := map[string]string{}
	var mu sync.Mutex
	for _, a := range []struct{ id, typ string }{{"agent-a", "example-builder"}, {"agent-b", "example-merger"}, {"", ""}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := h.fire(EventPreToolUseBash, bashPayload(a.id, a.typ, programCommand))
			command, _, err := commandOf(res)
			if err != nil {
				t.Errorf("agent %q: %v", a.id, err)
				return
			}
			dir, err := dirIn(command)
			if err != nil {
				t.Errorf("agent %q: %v", a.id, err)
				return
			}
			mu.Lock()
			dirs[a.id] = dir
			mu.Unlock()
		}()
	}
	wg.Wait()
	if dirs["agent-a"] == dirs["agent-b"] || dirs["agent-a"] == dirs[""] || dirs["agent-b"] == dirs[""] {
		t.Fatalf("agents share a directory: %v", dirs)
	}
	// Each directory holds the token issued for that agent's own definition.
	for id, typ := range map[string]string{"agent-a": "example-builder", "agent-b": "example-merger"} {
		tok, err := os.ReadFile(filepath.Join(dirs[id], identity.DeliveryFile))
		if err != nil || !strings.Contains(string(tok), "child-token-"+id) {
			t.Errorf("%s (%s): %q %v", id, typ, tok, err)
		}
	}
	types := map[string]string{}
	for _, c := range h.fake.childRequests() {
		types[c.AgentID] = c.AgentType
	}
	if types["agent-a"] != "example-builder" || types["agent-b"] != "example-merger" {
		t.Fatalf("child requests %v", types)
	}
}

// A spawn whose start event never arrived (or arrived without an id) is still
// delivered an assertion on its first Bash call.
func TestFirstBashCallIssuesTheChildWhenStartWasMissed(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	res := h.fire(EventPreToolUseBash, bashPayload("late-agent", "example-builder", programCommand))
	command, _ := rewrittenCommand(t, res)
	if dirOf(t, command) == "" || len(h.fake.childRequests()) != 1 {
		t.Fatalf("children %+v", h.fake.childRequests())
	}
	// A second call reuses the directory.
	res = h.fire(EventPreToolUseBash, bashPayload("late-agent", "example-builder", programCommand))
	again, _ := rewrittenCommand(t, res)
	if dirOf(t, again) != dirOf(t, command) || len(h.fake.childRequests()) != 1 {
		t.Fatalf("a second call issued again: %d children", len(h.fake.childRequests()))
	}
}

// The delivery lookup is keyed by the agent id alone: the type is needed only to
// issue, so a call that carries just the id finds the directory issued at start.
func TestPreToolUseWithOnlyAnAgentIDFindsTheDirectoryIssuedAtStart(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	startAgent(t, h, "agent-one", "example-builder")
	issued, ok, err := h.hook.Store.Get(testSession, "agent-one")
	if err != nil || !ok {
		t.Fatalf("no record after start: %v", err)
	}
	res := h.fire(EventPreToolUseBash, map[string]any{
		"session_id": testSession, "tool_name": "Bash", "agent_id": "agent-one",
		"tool_input": map[string]any{"command": programCommand},
	})
	command, _ := rewrittenCommand(t, res)
	if dirOf(t, command) != issued.Dir {
		t.Fatalf("delivered %q, issued %q", dirOf(t, command), issued.Dir)
	}
	if n := len(h.fake.childRequests()); n != 1 {
		t.Fatalf("a second child was issued: %d", n)
	}
}

// Payload-derived keys are refused by the Store itself, so no call site can skip
// the check, and a refused key creates nothing on disk.
func TestStoreRefusesUnsafeKeysItself(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	s := Store{Root: root}
	rec := Record{Dir: "/x", ExpiresAt: 1}
	bad := []string{"", ".", "..", "../x", "a/b", `a\b`, "a\x00b", ".hidden", "-x", strings.Repeat("a", 129), "a b", "a\nb"}
	for _, key := range bad {
		pairs := [][2]string{{key, ""}, {key, "agent-ok"}}
		// An empty agent id names the session record, which is valid.
		if key != "" {
			pairs = append(pairs, [2]string{testSession, key})
		}
		for _, pair := range pairs {
			if _, _, err := s.Get(pair[0], pair[1]); err == nil {
				t.Errorf("Get(%q,%q) accepted", pair[0], pair[1])
			}
			if err := s.Put(pair[0], pair[1], rec); err == nil {
				t.Errorf("Put(%q,%q) accepted", pair[0], pair[1])
			}
			if _, err := s.PutNew(pair[0], pair[1], rec); err == nil {
				t.Errorf("PutNew(%q,%q) accepted", pair[0], pair[1])
			}
			if err := s.Delete(pair[0], pair[1]); err == nil {
				t.Errorf("Delete(%q,%q) accepted", pair[0], pair[1])
			}
		}
	}
	// Only "the root was never created" proves nothing was written; any other
	// read error means the check could not run.
	entries, err := os.ReadDir(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		t.Fatalf("the store root could not be read: %v", err)
	case len(entries) != 0:
		t.Fatalf("a refused key left %v", entries)
	}
	if err := s.Put(testSession, "agent-ok", rec); err != nil {
		t.Fatal(err)
	}
}

// Parallel tool calls of one agent race to deliver; exactly one directory
// survives and every call names it.
func TestRacingCallsOfOneAgentConvergeOnOneDirectory(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[string]bool{}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := h.fire(EventPreToolUseBash, bashPayload("racer", "example-builder", programCommand))
			command, _, err := commandOf(res)
			if err != nil {
				t.Errorf("racer: %v", err)
				return
			}
			dir, err := dirIn(command)
			if err != nil {
				t.Errorf("racer: %v", err)
				return
			}
			mu.Lock()
			seen[dir] = true
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(seen) != 1 {
		t.Fatalf("calls named %d directories: %v", len(seen), seen)
	}
	// The session directory and the winner's: every loser removed its own.
	if dirs := h.fake.deliveryDirs(); len(dirs) != 2 {
		t.Fatalf("delivery directories left: %v", dirs)
	}
}

// A stop leaves the agent's record and directory to expiry, the issuer's reaper and
// Store.Prune: a stopped agent can be resumed with the same agent_id. Each row runs
// its events through Handle and checks the outcome and the enforce-mode log.
func TestSubagentStop(t *testing.T) {
	stop := func(h *harness, id string) {
		h.fire(EventSubagentStop, map[string]any{"session_id": testSession, "agent_id": id, "agent_type": "example-builder"})
	}
	call := func(h *harness, id string) Result {
		return h.fire(EventPreToolUseBash, bashPayload(id, "example-builder", programCommand))
	}
	for _, tc := range []struct {
		name       string
		started    bool // agent-one has a subagent-start before the first call
		run        func(t *testing.T, h *harness)
		wantLog    []string
		wantNoLog  []string
		wantIssued int // child requests in total
	}{
		{
			name: "stop then a call with no new start gets the same directory", started: true, wantIssued: 1,
			run: func(t *testing.T, h *harness) {
				command, _ := rewrittenCommand(t, call(h, "agent-one"))
				dir := dirOf(t, command)
				// The holder wrote into its scratch directory.
				if err := os.WriteFile(filepath.Join(dir, "tmp", "scratch"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				stop(h, "agent-one")
				if _, ok, _ := h.hook.Store.Get(testSession, "agent-one"); !ok {
					t.Fatal("the record was removed")
				}
				if _, err := os.Stat(filepath.Join(dir, "tmp", "scratch")); err != nil {
					t.Fatalf("the directory was touched: %v", err)
				}
				command, _ = rewrittenCommand(t, call(h, "agent-one"))
				if got := dirOf(t, command); got != dir {
					t.Fatalf("delivered %q after the stop, want %q", got, dir)
				}
			},
			wantLog:   []string{"subagent-stop session=" + testSession + " agent=agent-one: agent-stopped"},
			wantNoLog: []string{"agent-removed", "child-issued", "child-reissued"},
		},
		{
			name: "stop leaves the session and siblings alone", started: true, wantIssued: 2,
			run: func(t *testing.T, h *harness) {
				startAgent(t, h, "agent-two", "example-builder")
				stop(h, "agent-one")
				for _, id := range []string{"", "agent-one", "agent-two"} {
					if res := call(h, id); len(res.Stdout) == 0 {
						t.Errorf("%q lost its delivery", id)
					}
				}
			},
			wantLog: []string{"agent=agent-one: agent-stopped"}, wantNoLog: []string{"agent=agent-two: agent-stopped"},
		},
		{
			name: "an expired record after a stop is not renewed", started: true, wantIssued: 1,
			run: func(t *testing.T, h *harness) {
				stop(h, "agent-one")
				h.hook.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
				if res := call(h, "agent-one"); len(res.Stdout) != 0 {
					t.Fatalf("an expired record was delivered: %q", res.Stdout)
				}
			},
			wantLog: []string{"agent-stopped", "no identity delivered: expired"}, wantNoLog: []string{"child-issued", "child-reissued"},
		},
		{
			name: "a stop with no record is named", wantIssued: 0,
			run:     func(t *testing.T, h *harness) { stop(h, "agent-one") },
			wantLog: []string{"subagent-stop session=" + testSession + " agent=agent-one: no-record"},
		},
		{
			name: "a record replaced after its directory is gone is logged", started: true, wantIssued: 2,
			run: func(t *testing.T, h *harness) {
				rec, _, _ := h.hook.Store.Get(testSession, "agent-one")
				if err := os.RemoveAll(rec.Dir); err != nil {
					t.Fatal(err)
				}
				call(h, "agent-one")
			},
			wantLog: []string{"pre-tool-use-bash session=" + testSession + " agent=agent-one: child-reissued"},
		},
		{
			name: "a call with no record issues and is logged", wantIssued: 1,
			run:     func(t *testing.T, h *harness) { call(h, "agent-one") },
			wantLog: []string{"pre-tool-use-bash session=" + testSession + " agent=agent-one: child-issued"},
		},
		{
			name: "an ordinary delivery adds no line", started: true, wantIssued: 1,
			run:       func(t *testing.T, h *harness) { call(h, "agent-one"); call(h, "") },
			wantNoLog: []string{"agent-one", "child-"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, ModeEnforce)
			startSession(t, h, "")
			if tc.started {
				startAgent(t, h, "agent-one", "example-builder")
			}
			tc.run(t, h)
			for _, s := range tc.wantLog {
				if !strings.Contains(h.log(), s) {
					t.Errorf("log %q lacks %q", h.log(), s)
				}
			}
			for _, s := range tc.wantNoLog {
				if strings.Contains(h.log(), s) {
					t.Errorf("log %q has %q", h.log(), s)
				}
			}
			if _, n := h.fake.counts(); n != tc.wantIssued {
				t.Errorf("%d child requests, want %d", n, tc.wantIssued)
			}
		})
	}
}

func TestRemoveDeliveryRefusesWhatTheIssuerDidNotCreate(t *testing.T) {
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	if err := os.Mkdir(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victim, identity.DeliveryFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDelivery(victim); err == nil {
		t.Error("a directory not named like a delivery directory was removed")
	}
	named := filepath.Join(base, "6000000001-00000000000000000000000000000001")
	if err := os.Mkdir(named, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDelivery(named); err == nil {
		t.Error("a directory holding no assertion was removed")
	}
	link := filepath.Join(base, "6000000002-00000000000000000000000000000002")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDelivery(link); err == nil {
		t.Error("a symlink was followed")
	}
	if _, err := os.Stat(filepath.Join(victim, identity.DeliveryFile)); err != nil {
		t.Errorf("the symlink target lost its content: %v", err)
	}
	if err := RemoveDelivery("relative/6000000003-00000000000000000000000000000003"); err == nil {
		t.Error("a relative path was accepted")
	}
	if err := RemoveDelivery(filepath.Join(base, "gone", "6000000004-00000000000000000000000000000004")); err != nil {
		t.Errorf("an already-missing directory is not an error: %v", err)
	}
}

func TestStateRecordNamingAnotherPathCannotMakeStopDeleteIt(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	victim := t.TempDir()
	if err := os.WriteFile(filepath.Join(victim, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.hook.Store.Put(testSession, "evil", Record{Dir: victim, ExpiresAt: time.Now().Unix() + 100}); err != nil {
		t.Fatal(err)
	}
	h.fire(EventSubagentStop, map[string]any{"session_id": testSession, "agent_id": "evil"})
	if _, err := os.Stat(filepath.Join(victim, "keep")); err != nil {
		t.Fatalf("stop deleted a path outside the issuer's naming: %v", err)
	}
}

func TestUserPromptSubmitRefreshesOnlyBelowTheThreshold(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	h.hook.RefreshBelow = 10 * time.Minute
	h.fake.TTL = 3600
	startSession(t, h, "example-builder")
	h.fire(EventUserPromptSubmit, map[string]any{"session_id": testSession})
	if s, _ := h.fake.counts(); s != 1 {
		t.Fatalf("refreshed with an hour left: %d session requests", s)
	}
	before, _, _ := h.hook.Store.Get(testSession, "")
	h.hook.Now = func() time.Time { return time.Now().Add(55 * time.Minute) }
	h.fire(EventUserPromptSubmit, map[string]any{"session_id": testSession})
	if s, _ := h.fake.counts(); s != 2 {
		t.Fatalf("did not refresh with five minutes left: %d session requests", s)
	}
	after, _, _ := h.hook.Store.Get(testSession, "")
	if after.Dir == before.Dir || after.Definition != "example-builder" {
		t.Fatalf("record %+v -> %+v", before, after)
	}
	if h.fake.sessions[1].Definition != "example-builder" {
		t.Fatalf("the refresh asked for %+v", h.fake.sessions[1])
	}
	// A command already running under the old directory keeps working.
	if _, err := os.Stat(before.Dir); err != nil {
		t.Fatalf("the previous session directory was removed: %v", err)
	}
}

func TestUserPromptSubmitWithRefreshDisabledDoesNothing(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	h.hook.Now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	h.fire(EventUserPromptSubmit, map[string]any{"session_id": testSession})
	if s, _ := h.fake.counts(); s != 1 {
		t.Fatalf("%d session requests", s)
	}
}

func TestExpiredAssertionIsNotDelivered(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	h.hook.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if res := h.fire(EventPreToolUseBash, bashPayload("", "", programCommand)); len(res.Stdout) != 0 {
		t.Fatalf("an expired assertion was delivered: %q", res.Stdout)
	}
}

func TestWarnModeRewritesNothingAndCapturesShapesWithoutValues(t *testing.T) {
	h := newHarness(t, ModeWarn)
	startSession(t, h, "example-builder")
	startAgent(t, h, "agent-one", "example-builder")
	secret := "make super-secret-value-12345"
	res := h.fire(EventPreToolUseBash, bashPayload("agent-one", "example-builder", secret))
	if len(res.Stdout) != 0 {
		t.Fatalf("warn mode rewrote a call: %q", res.Stdout)
	}
	raw, err := os.ReadFile(filepath.Join(h.state, "shapes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "super-secret") || strings.Contains(string(raw), "agent-one") || strings.Contains(string(raw), testSession) {
		t.Fatalf("a payload value reached the capture: %s", raw)
	}
	var entries []CaptureEntry
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var e CaptureEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	if len(entries) != 3 {
		t.Fatalf("%d capture entries: %s", len(entries), raw)
	}
	last := entries[2]
	if last.Event != EventPreToolUseBash || last.Decision != "would-deliver" || last.Members["agent_id"] != "string" ||
		last.Members["tool_input"] != "object" || last.ToolInput["command"] != "string" || last.ToolInput["run_in_background"] != "boolean" {
		t.Fatalf("pre-tool-use capture %+v", last)
	}
	if len(last.Ancestry) == 0 || last.Ancestry[0].PID != os.Getpid() {
		t.Fatalf("the process tree was not captured: %+v", last.Ancestry)
	}
}

func TestEnforceModeDoesNotCapture(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	if _, err := os.Stat(filepath.Join(h.state, "shapes.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("enforce mode wrote a capture file: %v", err)
	}
}

func TestIssuerFailuresNeverBlockOrPrint(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	h.fake.Fail = true
	startSession(t, h, "example-unknown")
	if !strings.Contains(h.log(), "definition_unknown") {
		t.Fatalf("the failure was not logged: %q", h.log())
	}
	if res := h.fire(EventPreToolUseBash, bashPayload("", "", programCommand)); len(res.Stdout) != 0 || res.ExitCode != 0 {
		t.Fatalf("a call after a failed session start: %+v", res)
	}
	startAgent(t, h, "a1", "example-builder")
	if res := h.fire(EventPreToolUseBash, bashPayload("a1", "example-builder", programCommand)); len(res.Stdout) != 0 || res.ExitCode != 0 {
		t.Fatalf("a call by an agent with no session: %+v", res)
	}
}

func TestIssuerDownIsLoggedAndHarmless(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	h.hook.Issuer = identity.Client{Socket: filepath.Join(t.TempDir(), "absent.sock"), Timeout: time.Second}
	startSession(t, h, "")
	if res := h.fire(EventPreToolUseBash, bashPayload("", "", programCommand)); len(res.Stdout) != 0 || res.ExitCode != 0 {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(h.log(), "absent.sock") {
		t.Fatalf("log %q", h.log())
	}
}

func TestSlowIssuerIsBoundedByTheCallTimeout(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	h.fake.Delay = 3 * time.Second
	h.hook.Issuer = identity.Client{Socket: h.fake.Socket, Timeout: 300 * time.Millisecond}
	start := time.Now()
	startSession(t, h, "")
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("a slow issuer held the hook for %s", took)
	}
}

func TestUndeliverablePathIsRefusedNotQuoted(t *testing.T) {
	for _, dir := range []string{"/tmp/a b/6000000001-00000000000000000000000000000001", "/tmp/a;b", "/tmp/$(x)", "/tmp/a'b", "relative", "/tmp/../x", "/tmp/a{b,c}", "/tmp/a`b`"} {
		if _, err := ExportStatement(dir); err == nil {
			t.Errorf("%q was accepted", dir)
		}
	}
	if s, err := ExportStatement("/run/gk/spawn/6000000001-00000000000000000000000000000001"); err != nil || s != "export CLAGENTIC_IDENTITY_DIR=/run/gk/spawn/6000000001-00000000000000000000000000000001; " {
		t.Fatalf("%q %v", s, err)
	}
}

func TestPruneRemovesOnlyOldSessionState(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	startSession(t, h, "")
	old := filepath.Join(h.state, "old-session")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	h.hook.Store.Prune(time.Now(), pruneAfter)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("old state kept: %v", err)
	}
	if _, ok, _ := h.hook.Store.Get(testSession, ""); !ok {
		t.Error("the live session state was pruned")
	}
}

func TestStateDirectoryOthersCanWriteIsRefused(t *testing.T) {
	h := newHarness(t, ModeEnforce)
	if err := os.MkdirAll(h.state, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.state, 0o777); err != nil {
		t.Fatal(err)
	}
	startSession(t, h, "")
	if _, ok, _ := h.hook.Store.Get(testSession, ""); ok {
		t.Fatal("state was kept in a directory others can write")
	}
	if !strings.Contains(h.log(), "writable by group or other") {
		t.Fatalf("log %q", h.log())
	}
}

// After a serve restart the issuer no longer knows the stored session assertion,
// and a restart that removes the spawn root leaves records naming directories that
// no longer exist. Events run through Handle with the issuer restarted or the
// directories removed between them. The child issue answers its parent_unknown
// refusal, and a missing directory, with one new session assertion per event and
// one more attempt; an expired record is never renewed, and nothing else is
// recovered.
func TestChildIssueAfterIssuerRestart(t *testing.T) {
	removeDir := func(id string) func(t *testing.T, h *harness) {
		return func(t *testing.T, h *harness) {
			rec, _, _ := h.hook.Store.Get(testSession, id)
			if err := os.RemoveAll(rec.Dir); err != nil {
				t.Fatal(err)
			}
		}
	}
	expire := func(id string) func(t *testing.T, h *harness) {
		return func(t *testing.T, h *harness) {
			rec, _, _ := h.hook.Store.Get(testSession, id)
			rec.ExpiresAt = time.Now().Add(-time.Minute).Unix()
			if err := h.hook.Store.Put(testSession, id, rec); err != nil {
				t.Fatal(err)
			}
		}
	}
	forgetType := func(id string) func(t *testing.T, h *harness) {
		return func(t *testing.T, h *harness) {
			rec, _, _ := h.hook.Store.Get(testSession, id)
			rec.AgentType = ""
			if err := h.hook.Store.Put(testSession, id, rec); err != nil {
				t.Fatal(err)
			}
		}
	}
	both := func(fns ...func(t *testing.T, h *harness)) func(t *testing.T, h *harness) {
		return func(t *testing.T, h *harness) {
			for _, fn := range fns {
				fn(t, h)
			}
		}
	}
	type row struct {
		name         string
		restart      bool // the issuer forgets every token issued so far
		agentFirst   bool // an agent a1 started before the damage
		idOnly       bool // the agent's Bash call carries an agent_id and no agent_type
		// recoverIssuer clears the child refusal after the event and repeats it.
		recoverIssuer bool
		// wantType, when set, is the agent_type the agent's record must still hold.
		wantType string
		damage      func(t *testing.T, h *harness)
		setup        func(f *fakeIssuer)
		event        string // session-bash, agent-bash, new-agent-start, agent-start
		wantSessions int    // issue-session calls in total, the start's included
		wantChildren int
		wantChild    bool // the agent has a record afterwards (agent events only)
		wantNewDir   bool // the session record names a new directory
		wantDelivery bool
		wantLog      string // must appear in the hook log; empty for no check
	}
	refuse := func(f *fakeIssuer) { f.RefuseChild = map[string]bool{"example-builder": true} }
	for _, tc := range []row{
		{name: "AC1 subagent-start re-issues once", restart: true, event: "new-agent-start", wantSessions: 2, wantChildren: 2, wantChild: true, wantNewDir: true},
		{name: "AC2 bash fallback re-issues once", restart: true, event: "agent-bash", wantSessions: 2, wantChildren: 2, wantChild: true, wantNewDir: true, wantDelivery: true},
		{name: "AC3 another refusal code changes nothing", restart: true, setup: refuse, event: "new-agent-start", wantSessions: 1, wantChildren: 1},
		{name: "AC4 parent_unknown twice stops after one re-issue", restart: true, setup: func(f *fakeIssuer) { f.ParentUnknown = true }, event: "new-agent-start", wantSessions: 2, wantChildren: 2, wantNewDir: true},
		{name: "AC4 failing re-issue is not retried", restart: true, setup: func(f *fakeIssuer) { f.Fail = true }, event: "new-agent-start", wantSessions: 2, wantChildren: 1},

		{name: "missing session dir: session bash re-issues", damage: removeDir(""), event: "session-bash", wantSessions: 2, wantNewDir: true, wantDelivery: true},
		{name: "missing session dir: subagent-start re-issues", damage: removeDir(""), event: "new-agent-start", wantSessions: 2, wantChildren: 1, wantChild: true, wantNewDir: true},
		{name: "missing session dir: first agent bash re-issues", damage: removeDir(""), event: "agent-bash", wantSessions: 2, wantChildren: 1, wantChild: true, wantNewDir: true, wantDelivery: true},
		{name: "missing child dir: agent bash issues the child again", agentFirst: true, damage: removeDir("a1"), event: "agent-bash", wantSessions: 1, wantChildren: 2, wantChild: true, wantDelivery: true},
		{name: "missing child dir: repeated subagent-start issues again", agentFirst: true, damage: removeDir("a1"), event: "agent-start", wantSessions: 1, wantChildren: 2, wantChild: true},
		{name: "both dirs missing: one session re-issue", agentFirst: true, damage: both(removeDir("a1"), removeDir("")), event: "agent-bash", wantSessions: 2, wantChildren: 2, wantChild: true, wantNewDir: true, wantDelivery: true},
		{name: "missing session dir then parent_unknown: no second re-issue", damage: removeDir(""), setup: func(f *fakeIssuer) { f.ParentUnknown = true }, event: "new-agent-start", wantSessions: 2, wantChildren: 1, wantNewDir: true, wantLog: "parent_unknown"},
		{name: "missing child dir then parent_unknown: one re-issue", agentFirst: true, damage: removeDir("a1"), setup: func(f *fakeIssuer) { f.ParentUnknown = true }, event: "agent-bash", wantSessions: 2, wantChildren: 3, wantChild: true, wantNewDir: true, wantLog: "parent_unknown"},
		{name: "unusable but present dir is not recovered", damage: func(t *testing.T, h *harness) {
			rec, _, _ := h.hook.Store.Get(testSession, "")
			jwt := filepath.Join(rec.Dir, identity.DeliveryFile)
			if err := os.Remove(jwt); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(jwt, 0o700); err != nil {
				t.Fatal(err)
			}
		}, event: "session-bash", wantSessions: 1, wantLog: "not a regular file"},
		{name: "failing re-issue after a missing dir is not retried", damage: removeDir(""), setup: func(f *fakeIssuer) { f.Fail = true }, event: "session-bash", wantSessions: 2, wantLog: "definition_unknown"},
		{name: "other child refusal after a missing child dir is not recovered", agentFirst: true, damage: removeDir("a1"), setup: refuse, event: "agent-bash", wantSessions: 1, wantChildren: 2, wantChild: true, wantLog: "definition_unknown"},

		{name: "agent_id-only call on a stale child is issued with the stored type", agentFirst: true, idOnly: true, damage: removeDir("a1"), event: "agent-bash", wantSessions: 1, wantChildren: 2, wantChild: true, wantDelivery: true},
		{name: "stale child whose re-issue fails keeps its record and stored type", agentFirst: true, idOnly: true, damage: removeDir("a1"), setup: refuse, event: "agent-bash", wantSessions: 1, wantChildren: 2, wantChild: true, wantType: "example-builder", wantLog: "definition_unknown"},
		{name: "a later agent_id-only call re-issues once the issuer recovers", agentFirst: true, idOnly: true, damage: removeDir("a1"), setup: refuse, recoverIssuer: true, event: "agent-bash", wantSessions: 1, wantChildren: 3, wantChild: true, wantType: "example-builder", wantDelivery: true, wantLog: "definition_unknown"},
		{name: "agent_id-only call on a stale child with no usable type keeps the record", agentFirst: true, idOnly: true, damage: both(forgetType("a1"), removeDir("a1")), event: "agent-bash", wantSessions: 1, wantChildren: 1, wantChild: true, wantLog: "no such file"},

		{name: "expired session with a missing dir is not renewed", damage: both(expire(""), removeDir("")), event: "session-bash", wantSessions: 1, wantLog: "expired"},
		{name: "expired child with a missing dir is not dropped or re-issued", agentFirst: true, damage: both(expire("a1"), removeDir("a1")), event: "agent-bash", wantSessions: 1, wantChildren: 1, wantChild: true, wantLog: "expired"},
		{name: "subagent of an expired session with a missing dir is not issued", damage: both(expire(""), removeDir("")), event: "new-agent-start", wantSessions: 1, wantLog: "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, ModeEnforce)
			h.hook.Origin = "agent"
			startSession(t, h, "example-builder")
			if tc.agentFirst {
				startAgent(t, h, "a1", "example-builder")
			}
			before, _, err := h.hook.Store.Get(testSession, "")
			if err != nil {
				t.Fatal(err)
			}
			if tc.restart {
				h.fake.restart()
			}
			if tc.damage != nil {
				tc.damage(t, h)
			}
			if tc.setup != nil {
				tc.setup(h.fake)
			}
			agent := "late-agent"
			if tc.agentFirst {
				agent = "a1"
			}
			var res Result
			fireEvent := func() {
				switch tc.event {
				case "session-bash":
					res = h.fire(EventPreToolUseBash, bashPayload("", "", programCommand))
				case "agent-bash":
					p := bashPayload(agent, "example-builder", programCommand)
					if tc.idOnly {
						delete(p, "agent_type")
					}
					res = h.fire(EventPreToolUseBash, p)
				case "new-agent-start", "agent-start":
					startAgent(t, h, agent, "example-builder")
				}
			}
			fireEvent()
			if tc.recoverIssuer {
				// The issuer recovers; the same call is made again.
				h.fake.mu.Lock()
				h.fake.RefuseChild = nil
				h.fake.mu.Unlock()
				fireEvent()
			}
			if tc.wantType != "" {
				if rec, ok, err := h.hook.Store.Get(testSession, agent); err != nil || !ok || rec.AgentType != tc.wantType {
					t.Fatalf("the agent record %+v ok %v err %v lost its stored type %q", rec, ok, err, tc.wantType)
				}
			}
			sessions, children := h.fake.counts()
			if sessions != tc.wantSessions || children != tc.wantChildren {
				t.Fatalf("issue-session %d (want %d), issue-child %d (want %d)", sessions, tc.wantSessions, children, tc.wantChildren)
			}
			if tc.event != "session-bash" {
				_, gotChild, err := h.hook.Store.Get(testSession, agent)
				if err != nil || gotChild != tc.wantChild {
					t.Fatalf("child record %v (want %v), err %v", gotChild, tc.wantChild, err)
				}
			}
			after, _, err := h.hook.Store.Get(testSession, "")
			if err != nil {
				t.Fatal(err)
			}
			if (after.Dir != before.Dir) != tc.wantNewDir {
				t.Fatalf("session dir changed: %v, want %v", after.Dir != before.Dir, tc.wantNewDir)
			}
			if tc.wantNewDir && (after.Definition != "example-builder" || after.StartAgentType != "example-builder" || after.ExpiresAt == 0) {
				t.Fatalf("session record lost its fields: %+v", after)
			}
			if tc.restart && tc.wantChild {
				reqs := h.fake.childRequests()
				if reqs[0].ParentToken == reqs[1].ParentToken || !strings.HasPrefix(reqs[1].ParentToken, "session-token-") {
					t.Fatalf("second attempt reused the old token: %+v", reqs)
				}
			}
			if tc.idOnly && tc.wantDelivery {
				reqs := h.fake.childRequests()
				if last := reqs[len(reqs)-1]; last.AgentType != "example-builder" {
					t.Fatalf("the child was issued with type %q, want the stored one", last.AgentType)
				}
			}
			if strings.HasSuffix(tc.event, "bash") {
				if tc.wantDelivery {
					command, _ := rewrittenCommand(t, res)
					dir := dirOf(t, command)
					if err := dirUsable(dir); err != nil {
						t.Fatalf("delivered directory is not usable: %v", err)
					}
					id := agent
					if tc.event == "session-bash" {
						id = ""
					}
					if rec, ok, err := h.hook.Store.Get(testSession, id); err != nil || !ok || rec.Dir != dir {
						t.Fatalf("stored record %+v ok %v err %v, delivered %s", rec, ok, err, dir)
					}
				} else if len(res.Stdout) != 0 {
					t.Fatalf("rewrote a call that should fail open: %q", res.Stdout)
				}
			}
			if tc.wantLog != "" && !strings.Contains(h.log(), tc.wantLog) {
				t.Fatalf("log %q does not name %q", h.log(), tc.wantLog)
			}
		})
	}
}
