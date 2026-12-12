package hook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// Mode selects what a registered hook does with what it learns.
type Mode string

const (
	// ModeWarn issues and records but rewrites nothing, and captures the shape of
	// every event and the process tree it ran in. A registration ships in this
	// mode first.
	ModeWarn Mode = "warn"
	// ModeEnforce additionally delivers the directory into Bash commands.
	ModeEnforce Mode = "enforce"
)

// ParseMode validates a mode name.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeWarn, ModeEnforce:
		return Mode(s), nil
	}
	return "", fmt.Errorf("mode %q is not warn or enforce", s)
}

// Issuer is the part of the issuer client a hook needs.
type Issuer interface {
	IssueSession(identity.SessionRequest) (*identity.Issued, error)
	IssueChild(identity.ChildRequest) (*identity.Issued, error)
}

// UnavailableIssuer is the issuer of a hook whose socket could not be resolved:
// every request fails with Err, so the event runs, logs the reason and changes
// nothing.
type UnavailableIssuer struct{ Err error }

// IssueSession always fails with the configured error.
func (u UnavailableIssuer) IssueSession(identity.SessionRequest) (*identity.Issued, error) {
	return nil, u.Err
}

// IssueChild always fails with the configured error.
func (u UnavailableIssuer) IssueChild(identity.ChildRequest) (*identity.Issued, error) {
	return nil, u.Err
}

// Event names the registered hook subcommands accept.
const (
	EventSessionStart     = "session-start"
	EventSubagentStart    = "subagent-start"
	EventPreToolUseBash   = "pre-tool-use-bash"
	EventSubagentStop     = "subagent-stop"
	EventUserPromptSubmit = "user-prompt-submit"
)

// Events lists every event name.
var Events = []string{EventSessionStart, EventSubagentStart, EventPreToolUseBash, EventSubagentStop, EventUserPromptSubmit}

// pruneAfter is how long an untouched session's state is kept.
const pruneAfter = 48 * time.Hour

// ClaudeCode handles Claude Code hook events.
type ClaudeCode struct {
	Issuer Issuer
	Store  Store
	Mode   Mode
	// Origin is sent on issue-session; empty lets the issuer choose. It is
	// configuration, never read from the payload.
	Origin string
	// RefreshBelow is the remaining lifetime under which user-prompt-submit
	// asks for a new session assertion; zero disables refresh.
	RefreshBelow time.Duration
	// Compose names an executable run first on pre-tool-use-bash; see
	// composedPreToolUse. It is fixed at registration, never read from a payload.
	Compose string
	// AllowRewritten makes a rewritten Bash call carry permissionDecision allow
	// next to updatedInput. It is a documented setting for sessions that run under
	// the runtime's sandbox, fixed at registration and never read from a payload.
	// Off (the default), the reply carries no decision, as it always has.
	AllowRewritten bool
	// ExemptCommands are command globs (see ValidateExemptGlob) whose calls are
	// left unrewritten, for runtimes that match a sandbox exclusion against the
	// rewritten command. Fixed at registration, never read from a payload; empty
	// by default.
	ExemptCommands []string
	// ExemptTemplates pair an exempt glob with an argument template (see
	// ValidateExemptTemplate): an exempt call whose glob has one gets the rendered
	// template appended. Fixed at registration, never read from a payload; empty
	// by default.
	ExemptTemplates []ExemptTemplate
	// DeliverCommands are command globs (see ValidateDeliverGlob). When any is set,
	// a call is rewritten only if it is exactly one simple command matching one of
	// them; every other call is left alone and keeps the runtime's own permission
	// handling. Exempt globs are still checked first. Fixed at registration, never
	// read from a payload; empty by default, which rewrites every call as before.
	DeliverCommands []string
	// UpstreamTimeout is the budget the composed hook gets: the timeout the
	// registration gives it, so a slow upstream is cut off exactly where the
	// runtime would have cut it off alone. Zero means DefaultUpstreamTimeout.
	UpstreamTimeout time.Duration
	Log             Log
	Capture         Capture
	Now             func() time.Time
	// HookPID is the pid whose ancestry is captured.
	HookPID int
}

// ErrOriginHuman is the one message for a request that names origin human. The
// adapter never asks for, or synthesises, a human grade; it refuses before any
// request leaves the process.
var ErrOriginHuman = errors.New("origin human is never requested by the adapter")

func (h *ClaudeCode) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// Result is what a hook process writes and exits with.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Handle processes one event. It fails open: every error is logged and yields an
// empty result, so a failing, erroring or slow hook never blocks a tool call. The
// one exception is a composed upstream hook, whose result (a deny included) is
// the result of the process unless HandleComposed adds its one statement.
func (h *ClaudeCode) Handle(event string, in io.Reader) Result {
	if event == EventPreToolUseBash && h.Compose != "" {
		// The upstream gets the whole stdin, streamed before any size cap or parse;
		// raw is gatekeeper's bounded copy.
		raw, up, upErr, readErr := RunComposed(h.Compose, in, h.UpstreamTimeout)
		if readErr != nil {
			h.Log.Printf("%s: reading the payload: %v", event, readErr)
		}
		if upErr != nil {
			h.Log.Printf("%s: %v", event, upErr)
		}
		return h.HandleComposed(raw, up, upErr)
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxPayloadBytes+1))
	if err != nil || len(raw) > maxPayloadBytes {
		h.Log.Printf("%s: cannot read the payload: %v", event, err)
		return Result{}
	}
	p, err := ParsePayload(bytes.NewReader(raw))
	if err != nil {
		h.Log.Printf("%s: %v", event, err)
		return Result{}
	}
	var res Result
	var decision string
	switch event {
	case EventSessionStart:
		decision, err = h.sessionStart(p)
	case EventUserPromptSubmit:
		decision, err = h.userPromptSubmit(p)
	case EventSubagentStart:
		decision, err = h.subagentStart(p)
	case EventSubagentStop:
		decision, err = h.subagentStop(p)
	case EventPreToolUseBash:
		res, decision, err = h.preToolUseBash(p)
	default:
		err = fmt.Errorf("unknown event %q", event)
	}
	h.finish(event, p, decision, err)
	return res
}

// loggedDecisions are the no-rewrite outcomes on the identity path that carry no
// error of their own. Every other no-rewrite outcome either logs its error or is
// not a refusal (the command needs no identity, already carries one, or is not
// a Bash call).
var loggedDecisions = map[string]bool{
	"agentless-type-mismatch": true,
	"expired":                 true,
	"no-session":              true,
}

// finish logs a failed event and, in warn mode, captures its shape.
func (h *ClaudeCode) finish(event string, p Payload, decision string, err error) {
	if err != nil {
		h.Log.Printf("%s session=%s agent=%s: %v", event, p.SessionID, p.AgentID, err)
		if decision == "" {
			decision = "error"
		}
	} else if h.Mode == ModeEnforce && event == EventPreToolUseBash && loggedDecisions[decision] {
		// Warn mode records every decision in the capture file; enforce mode has
		// none, so a call that gets no identity is named here or it is invisible.
		h.Log.Printf("%s session=%s agent=%s: no identity delivered: %s", event, p.SessionID, p.AgentID, decision)
	} else if h.Mode == ModeEnforce && event == EventSubagentStop {
		// A stop leaves the agent's directory in place, so the order of a stop and a
		// later call can only be rebuilt from the log.
		h.Log.Printf("%s session=%s agent=%s: %s", event, p.SessionID, p.AgentID, decision)
	}
	if h.Mode == ModeWarn {
		h.Capture.Record(event, p, decision, Ancestry(h.HookPID))
	}
}

// request asks the issuer for a session, always without a human grade: the
// adapter never requests or synthesises one.
func (h *ClaudeCode) requestSession(definition string) (*identity.Issued, error) {
	if h.Origin == "human" {
		return nil, ErrOriginHuman
	}
	req := identity.SessionRequest{Origin: h.Origin}
	if definition != "" {
		req.Definition = definition
	}
	return h.Issuer.IssueSession(req)
}

func (h *ClaudeCode) sessionStart(p Payload) (string, error) {
	if !safeName.MatchString(p.SessionID) {
		return "skipped", errors.New("no usable session_id")
	}
	h.Store.Prune(h.now(), pruneAfter)
	definition := ""
	if safeName.MatchString(p.AgentType) {
		definition = p.AgentType
	}
	issued, err := h.requestSession(definition)
	if err != nil {
		return "issue-failed", err
	}
	if err := CheckDeliverable(issued.Dir); err != nil {
		return "undeliverable", err
	}
	// The previous directory, if any, is left for the issuer's reaper: a command
	// started under it may still be running.
	rec := Record{Dir: issued.Dir, ExpiresAt: issued.ExpiresAt, Definition: definition, StartAgentType: p.AgentType}
	if err := h.Store.Put(p.SessionID, "", rec); err != nil {
		return "state-failed", err
	}
	return "session-issued", nil
}

func (h *ClaudeCode) userPromptSubmit(p Payload) (string, error) {
	if h.RefreshBelow <= 0 || !safeName.MatchString(p.SessionID) {
		return "skipped", nil
	}
	rec, ok, err := h.Store.Get(p.SessionID, "")
	if err != nil || !ok {
		return "no-session", err
	}
	if rec.ExpiresAt-h.now().Unix() > int64(h.RefreshBelow/time.Second) {
		return "fresh", nil
	}
	issued, err := h.requestSession(rec.Definition)
	if err != nil {
		return "refresh-failed", err
	}
	if err := CheckDeliverable(issued.Dir); err != nil {
		return "undeliverable", err
	}
	rec.Dir, rec.ExpiresAt = issued.Dir, issued.ExpiresAt
	if err := h.Store.Put(p.SessionID, "", rec); err != nil {
		return "state-failed", err
	}
	return "session-refreshed", nil
}

func (h *ClaudeCode) subagentStart(p Payload) (string, error) {
	_, decision, err := h.ensureAgent(EventSubagentStart, p, &sessionReissue{})
	return decision, err
}

// sessionReissue carries the one new session assertion a single hook event may
// request, whichever trigger fires first: parent_unknown after an issuer restart,
// or a delivery directory that no longer exists. A second failure of any kind is
// returned as it is.
type sessionReissue struct{ done bool }

// missing reports a delivery directory, or the assertion file in it, that does
// not exist, which is what an issuer restart that removed its spawn root leaves.
// Any other way a directory fails dirUsable is not recovered.
func missing(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// errExpired is what reissueSession returns for a record past its expiry.
var errExpired = errors.New("the session assertion has expired")

// reissueSession requests a new session assertion from the stored definition and
// stores it as a refresh stores it. The old directory, if it still exists, is left
// for the issuer's reaper. An expired record is never renewed here: the issuer's
// reaper removes directories by age, so every expired record ends up with a missing
// one, and renewing on that would defeat expiry. It returns the updated record, or
// the decision and error of the step that failed ("expired" with errExpired).
func (h *ClaudeCode) reissueSession(sessionID string, rec Record, re *sessionReissue) (Record, string, error) {
	if rec.ExpiresAt <= h.now().Unix() {
		return rec, "expired", errExpired
	}
	re.done = true
	fresh, err := h.requestSession(rec.Definition)
	if err != nil {
		return rec, "reissue-failed", err
	}
	if err := CheckDeliverable(fresh.Dir); err != nil {
		return rec, "undeliverable", err
	}
	rec.Dir, rec.ExpiresAt = fresh.Dir, fresh.ExpiresAt
	if err := h.Store.Put(sessionID, "", rec); err != nil {
		return rec, "state-failed", err
	}
	return rec, "", nil
}

// ensureAgent returns the record of the payload's agent, issuing the child
// assertion when none exists. A payload without a usable agent_id is not an
// agent. The lookup is keyed by session and agent id alone: the agent type is
// needed only to issue, so a call that carries only an agent_id still finds the
// directory issued at subagent-start. The same path serves subagent-start and,
// as a fallback for a spawn whose start event never arrived, pre-tool-use-bash.
func (h *ClaudeCode) ensureAgent(event string, p Payload, re *sessionReissue) (Record, string, error) {
	if !safeName.MatchString(p.SessionID) {
		return Record{}, "skipped", errors.New("no usable session_id")
	}
	if !safeName.MatchString(p.AgentID) {
		return Record{}, "skipped", errors.New("no usable agent_id")
	}
	var stale *Record
	if rec, ok, err := h.Store.Get(p.SessionID, p.AgentID); err != nil {
		return Record{}, "state-failed", err
	} else if ok {
		// An expired record keeps its outcome (prefix reports it as expired); only a
		// live one is stale when its directory is gone.
		if rec.ExpiresAt <= h.now().Unix() || !missing(dirUsable(rec.Dir)) {
			return rec, "agent-known", nil
		}
		// The issuer's spawn root was removed under a live agent: the record names
		// nothing, so the child is issued again. A call that carries only an
		// agent_id issues with the type the record stored; when neither type is
		// usable the record is kept, so the call keeps its dir-unusable outcome.
		// The stale record stays in place until the replacement is issued, so a
		// failed re-issue loses nothing, the stored type included.
		if !safeName.MatchString(p.AgentType) {
			if !safeName.MatchString(rec.AgentType) {
				return rec, "agent-known", nil
			}
			p.AgentType = rec.AgentType
		}
		stale = &rec
	}
	if !safeName.MatchString(p.AgentType) {
		return Record{}, "skipped", errors.New("no usable agent_type to issue a child with")
	}
	parent, ok, err := h.Store.Get(p.SessionID, "")
	if err != nil {
		return Record{}, "state-failed", err
	}
	if !ok {
		return Record{}, "no-session", errors.New("no session assertion to issue a child from")
	}
	issued, decision, err := h.issueChild(p, parent, re)
	if err != nil {
		return Record{}, decision, err
	}
	if err := CheckDeliverable(issued.Dir); err != nil {
		return Record{}, "undeliverable", err
	}
	rec := Record{Dir: issued.Dir, ExpiresAt: issued.ExpiresAt, AgentType: p.AgentType}
	if stale != nil {
		// Replace only the record this call found stale: a concurrent hook may have
		// replaced it already, and its record is not ours to delete.
		cur, ok, err := h.Store.Get(p.SessionID, p.AgentID)
		if err == nil && ok && cur.Dir == stale.Dir {
			err = h.Store.Delete(p.SessionID, p.AgentID)
		}
		if err != nil {
			_ = RemoveDelivery(issued.Dir)
			return Record{}, "state-failed", err
		}
	}
	won, err := h.Store.PutNew(p.SessionID, p.AgentID, rec)
	if err != nil {
		_ = RemoveDelivery(issued.Dir)
		return Record{}, "state-failed", err
	}
	if !won {
		// Another hook of this agent delivered first; use its directory.
		_ = RemoveDelivery(issued.Dir)
		other, ok, err := h.Store.Get(p.SessionID, p.AgentID)
		if err != nil || !ok {
			return Record{}, "state-failed", fmt.Errorf("lost the delivery race and cannot read the winner: %v", err)
		}
		return other, "agent-known", nil
	}
	// An ordinary issue at subagent-start is not logged; a replaced stale record, or
	// an issue for a call that found no record, is a directory the agent did not
	// already hold, which a stop-versus-call order needs to see.
	if h.Mode == ModeEnforce {
		switch {
		case stale != nil:
			h.Log.Printf("%s session=%s agent=%s: child-reissued (the record's directory was gone)", event, p.SessionID, p.AgentID)
		case event != EventSubagentStart:
			h.Log.Printf("%s session=%s agent=%s: child-issued (no record for the agent)", event, p.SessionID, p.AgentID)
		}
	}
	return rec, "child-issued", nil
}

// issueChild asks for the agent's child assertion from the session's stored one.
// The issuer keeps its parent tokens in memory, so after it restarts it refuses a
// session assertion issued by the previous process with parent_unknown, and a
// restart that removed its spawn root leaves no assertion file to read. Those two
// are answered with one new session assertion (the same definition, stored as a
// refresh stores it) and one more attempt; any other refusal, and a second
// failure of any kind, is returned as it is. The old directory is left for the
// issuer's reaper.
func (h *ClaudeCode) issueChild(p Payload, parent Record, re *sessionReissue) (*identity.Issued, string, error) {
	issue := func(dir string) (*identity.Issued, string, error) {
		token, err := os.ReadFile(filepath.Join(dir, identity.DeliveryFile))
		if err != nil {
			return nil, "no-session", fmt.Errorf("read the session assertion: %w", err)
		}
		issued, err := h.Issuer.IssueChild(identity.ChildRequest{
			ParentToken: strings.TrimSpace(string(token)), AgentType: p.AgentType, AgentID: p.AgentID,
		})
		if err != nil {
			return nil, "issue-failed", err
		}
		return issued, "", nil
	}
	issued, decision, err := issue(parent.Dir)
	if err == nil {
		return issued, "", nil
	}
	ie, ok := identity.IsIssueError(err)
	unknownParent := decision == "issue-failed" && ok && ie.Code == identity.CodeParentUnknown
	if re.done || !(unknownParent || (decision == "no-session" && missing(err))) {
		return nil, decision, err
	}
	parent, decision, err = h.reissueSession(p.SessionID, parent, re)
	if err != nil {
		return nil, decision, err
	}
	return issue(parent.Dir)
}

func (h *ClaudeCode) subagentStop(p Payload) (string, error) {
	if !safeName.MatchString(p.SessionID) || !safeName.MatchString(p.AgentID) {
		return "skipped", errors.New("no usable session_id and agent_id")
	}
	_, ok, err := h.Store.Get(p.SessionID, p.AgentID)
	if err != nil {
		return "state-failed", err
	}
	if !ok {
		return "no-record", nil
	}
	// A stop is not the end of the agent: a stopped agent can be resumed with the
	// same agent_id, and a command it started may still be running. Its record and
	// directory are left to expiry, the issuer's reaper (directory) and Store.Prune
	// (record), as a session's are.
	return "agent-stopped", nil
}

// preToolUseBash decides the rewrite of one Bash call. A rewrite is updatedInput
// alone, and every other outcome is empty output, so the runtime's own permission
// flow decides. The one exception is the AllowRewritten setting, under which a
// rewrite also carries permissionDecision allow.
func (h *ClaudeCode) preToolUseBash(p Payload) (Result, string, error) {
	if p.ToolName != "Bash" {
		return Result{}, "not-bash", nil
	}
	return h.standalone(p)
}

// prefix returns the command with the delivery statement in front, or "" when no
// rewrite applies. In warn mode it never rewrites.
func (h *ClaudeCode) prefix(p Payload, command string) (rewritten, decision string, err error) {
	if matched, tmpl := exemptMatch(h.ExemptCommands, h.ExemptTemplates, command); matched {
		return h.exemptAppend(p, command, tmpl)
	}
	if AlreadyDelivers(command) {
		return "", "already-delivered", nil
	}
	if len(h.DeliverCommands) > 0 && !deliverMatch(h.DeliverCommands, command) {
		return "", DecisionNotListed, nil
	}
	// No rewrite, so the call stays a simple command the runtime's own read-only
	// approval still covers. This is the same no-decision outcome as any other
	// path that leaves the command alone.
	if CannotUseIdentity(command) {
		return "", "identity-not-needed", nil
	}
	rec, ok, d, err := h.callRecord(p)
	if !ok {
		return "", d, err
	}
	stmt, err := ExportStatement(rec.Dir)
	if err != nil {
		return "", "undeliverable", err
	}
	if h.Mode != ModeEnforce {
		return "", "would-deliver", nil
	}
	return stmt + command, "delivered", nil
}

// callRecord resolves the record whose directory the call carries: the agent's
// own for a call with an agent_id, the session's otherwise, with the reissue and
// expiry handling of both. ok is false when no usable directory results, with the
// decision and error that say why.
func (h *ClaudeCode) callRecord(p Payload) (rec Record, ok bool, decision string, err error) {
	re := &sessionReissue{}
	if p.AgentID != "" {
		var d string
		rec, d, err = h.ensureAgent(EventPreToolUseBash, p, re)
		if err != nil {
			return Record{}, false, d, err
		}
	} else {
		// agent_id is present on every subagent call and absent on the session's
		// own, whatever children are running (docs/RUNTIME-HOOKS.md, capture
		// provenance), so a call without one is the session's. A session's own
		// agent_type is the one its SessionStart carried; a call claiming another
		// type is not that session's, so it gets no identity. Child liveness is not
		// consulted: it cannot be known from a record that expires.
		sess, found, getErr := h.Store.Get(p.SessionID, "")
		if getErr != nil || !found {
			return Record{}, false, "no-session", getErr
		}
		if p.AgentType != "" && p.AgentType != sess.StartAgentType {
			return Record{}, false, "agentless-type-mismatch", nil
		}
		rec = sess
		if missing(dirUsable(rec.Dir)) {
			var d string
			if rec, d, err = h.reissueSession(p.SessionID, sess, re); errors.Is(err, errExpired) {
				return Record{}, false, d, nil
			} else if err != nil {
				return Record{}, false, d, err
			}
		}
	}
	if rec.ExpiresAt <= h.now().Unix() {
		return Record{}, false, "expired", nil
	}
	if err := dirUsable(rec.Dir); err != nil {
		return Record{}, false, "dir-unusable", err
	}
	return rec, true, "", nil
}

// mergeRewrite builds the PreToolUse reply for a rewritten call from reply, the
// members of an upstream reply (empty when standalone), specific, its
// hookSpecificOutput, and base, the tool input the rewrite starts from. base is
// copied whole so members other than the command (timeout, description,
// run_in_background) survive, and every other member of reply is kept.
//
// A permission decision is added only when allow is set (the AllowRewritten
// setting) and the reply carries none: otherwise the harness checks the rewritten
// command part by part, and the leading export is covered by the one allow rule
// hooks-install registers. A decision the upstream gave is kept as it was.
func mergeRewrite(reply, specific, base map[string]json.RawMessage, command string, allow bool) ([]byte, error) {
	updated := make(map[string]json.RawMessage, len(base)+1)
	for k, v := range base {
		updated[k] = v
	}
	cmd, err := json.Marshal(command)
	if err != nil {
		return nil, err
	}
	updated["command"] = cmd
	set := func(m map[string]json.RawMessage, k string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		m[k] = b
		return nil
	}
	if err := set(specific, "updatedInput", updated); err != nil {
		return nil, err
	}
	if allow {
		var given string
		if raw, ok := specific["permissionDecision"]; ok {
			_ = json.Unmarshal(raw, &given)
		}
		if given == "" {
			if err := set(specific, "permissionDecision", "allow"); err != nil {
				return nil, err
			}
		}
	}
	if _, ok := specific["hookEventName"]; !ok {
		if err := set(specific, "hookEventName", "PreToolUse"); err != nil {
			return nil, err
		}
	}
	if err := set(reply, "hookSpecificOutput", specific); err != nil {
		return nil, err
	}
	return json.Marshal(reply)
}
