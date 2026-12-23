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

// restartShapeName starts only its own isolated serve (own socket, config and
// spawn root) and never touches the run's shared issuer or a host's.
const restartShapeName = "hook/serve-restart-spawn-root-removed-reissues"

// shapeRestartSpawnRootRemoved asks `hook process` for a session against its own
// serve, before and after a restart that removes the spawn root, as a unit with
// RuntimeDirectoryPreserve=no does. The restarted serve must create the root
// again and deliver a new directory in it whose assertion verifies against the
// key set that serve published.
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

	_, before, err := e.hookProcess(ctx, serve.sock, defBuilder)
	if err != nil {
		return fmt.Errorf("session before the restart: %w", err)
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

	_, after, err := e.hookProcess(ctx, serve.sock, defBuilder)
	if err != nil {
		return fmt.Errorf("session after the restart: %w", err)
	}
	if after == before {
		return fmt.Errorf("the directory from before the restart was delivered again: %s", after)
	}
	if rel, err := filepath.Rel(serve.spawn, after); err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("the directory %s is outside the restarted serve's spawn root", after)
	}
	c, err := verifiedIn(after, *set)
	if err != nil {
		return fmt.Errorf("directory after the restart: %w", err)
	}
	if c.Grade != "workload" || c.Act == nil || c.Act.Sub != "agent:"+defBuilder {
		return fmt.Errorf("session claims %+v", c)
	}
	return nil
}

// verifiedIn reads the assertion in a delivery directory and verifies it against
// set, the key set a restarted serve published.
func verifiedIn(dir string, set identity.JWKS) (Claims, error) {
	raw, err := os.ReadFile(filepath.Join(dir, identity.DeliveryFile))
	if err != nil {
		return Claims{}, err
	}
	return VerifyAssertion(strings.TrimSpace(string(raw)), set, time.Now())
}
