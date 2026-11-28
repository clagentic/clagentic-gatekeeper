//go:build linux

package livetest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// restartShapeName is the one opt-in shape. It is not in the default set and so
// not in a --no-runtime run: it runs only when --shape names it, because it
// stops a serve and removes a spawn root, which the post-merge run must not do.
const restartShapeName = "hook/serve-restart-spawn-root-removed-reissues"

// optInShapes are the shapes a run includes only when --shape is given.
func (e *Env) optInShapes() []shape {
	return []shape{{restartShapeName, e.shapeRestartSpawnRootRemoved}}
}

// candidateShapes is every shape a --shape selection may pick from: the default
// set, plus the opt-in shapes when at least one prefix is given. With no prefix
// the run is the default set alone.
func candidateShapes(def, optIn []shape, prefixes []string) []shape {
	if len(prefixes) == 0 {
		return def
	}
	return append(append([]shape(nil), def...), optIn...)
}

// shapeRestartSpawnRootRemoved drives the real hook binary against its own serve
// across a restart that removes the spawn root, as a unit with
// RuntimeDirectoryPreserve=no does. After it, the session's own Bash call, a new
// subagent and the Bash call of an agent started before the restart must each
// deliver a directory that exists and whose assertion verifies against the
// restarted serve's key set.
func (e *Env) shapeRestartSpawnRootRemoved(ctx context.Context) error {
	dir, err := os.MkdirTemp(e.Dir, "rst-")
	if err != nil {
		return err
	}
	serve, cfgPath, err := e.writeRotationConfig(dir, "restart", "")
	if err != nil {
		return err
	}
	if _, err := e.launchRotationServe(ctx, serve, cfgPath); err != nil {
		return err
	}
	defer func() { _ = serve.stop() }()

	state := filepath.Join(dir, "state")
	event := func(name, payload string) error {
		res, err := e.hook(ctx, false, payload, hookArgsOn(serve.sock, name, state))
		return silent(name, res, err)
	}
	if err := event("session-start", `{"hook_event_name":"SessionStart","session_id":"live-s1","source":"startup","agent_type":"`+defLead+`"}`); err != nil {
		return err
	}
	if err := event("subagent-start", `{"hook_event_name":"SubagentStart","session_id":"live-s1","agent_id":"live-a1","agent_type":"`+defBuilder+`"}`); err != nil {
		return err
	}
	const command = "make build"
	beforeSession, err := e.bashCallOn(ctx, serve.sock, state, "", true, command)
	if err != nil {
		return fmt.Errorf("session call before the restart: %w", err)
	}
	beforeAgent, err := e.bashCallOn(ctx, serve.sock, state, "live-a1", true, command)
	if err != nil {
		return fmt.Errorf("agent call before the restart: %w", err)
	}

	if err := serve.stop(); err != nil {
		return err
	}
	if err := os.RemoveAll(serve.spawn); err != nil {
		return err
	}
	if _, err := os.Lstat(serve.spawn); !os.IsNotExist(err) {
		return fmt.Errorf("the spawn root is still present after its removal (%v)", err)
	}
	set, err := e.launchRotationServe(ctx, serve, cfgPath)
	if err != nil {
		return fmt.Errorf("restart serve on the same config and socket: %w", err)
	}

	sessionDir, err := e.bashCallOn(ctx, serve.sock, state, "", true, command)
	if err != nil {
		return fmt.Errorf("session call after the restart: %w", err)
	}
	if sessionDir == beforeSession {
		return fmt.Errorf("the session call delivered the directory from before the restart: %s", sessionDir)
	}
	if err := event("subagent-start", `{"hook_event_name":"SubagentStart","session_id":"live-s1","agent_id":"live-a2","agent_type":"`+defBuilder+`"}`); err != nil {
		return fmt.Errorf("new subagent after the restart: %w", err)
	}
	newAgentDir, err := e.bashCallOn(ctx, serve.sock, state, "live-a2", true, command)
	if err != nil {
		return fmt.Errorf("new agent call after the restart: %w", err)
	}
	// agent_id only: the runtime's Bash calls of a subagent may carry no agent_type,
	// so the stale child is issued again with the type its record stored.
	oldAgentDir, err := e.bashCallOn(ctx, serve.sock, state, "live-a1", false, command)
	if err != nil {
		return fmt.Errorf("call of the agent started before the restart: %w", err)
	}
	if oldAgentDir == beforeAgent {
		return fmt.Errorf("the pre-restart agent was delivered its old directory: %s", oldAgentDir)
	}

	session, err := verifiedIn(sessionDir, *set)
	if err != nil {
		return fmt.Errorf("session directory: %w", err)
	}
	if session.Grade != "workload" {
		return fmt.Errorf("session claims %+v", session)
	}
	for _, child := range []struct{ dir, spawn string }{{newAgentDir, "live-a2"}, {oldAgentDir, "live-a1"}} {
		c, err := verifiedIn(child.dir, *set)
		if err != nil {
			return fmt.Errorf("agent %s directory: %w", child.spawn, err)
		}
		if c.Grade != "harness" || c.Spawn != child.spawn || c.Sid != session.Sid || c.Act == nil || c.Act.Sub != "agent:"+defBuilder {
			return fmt.Errorf("agent %s claims %+v against session %+v", child.spawn, c, session)
		}
	}
	if rel, err := filepath.Rel(serve.spawn, sessionDir); err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("the session directory %s is outside the restarted serve's spawn root", sessionDir)
	}
	return nil
}

// verifiedIn reads the assertion in a delivery directory and verifies it against
// set, the key set a restarted serve published.
func verifiedIn(dir string, set identity.JWKS) (Claims, error) {
	if _, err := os.Stat(dir); err != nil {
		return Claims{}, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, identity.DeliveryFile))
	if err != nil {
		return Claims{}, err
	}
	return VerifyAssertion(strings.TrimSpace(string(raw)), set, time.Now())
}
