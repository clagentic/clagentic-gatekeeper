package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/internal/hook"
	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// hookEnvName is the delivery variable, named here once for the usage text.
const hookEnvName = hook.EnvDir

// hookCallTimeout bounds each call to the issuer socket.
const hookCallTimeout = 3 * time.Second

// The one line each removed command prints. It says what to do without the docs
// open, because it is read where the command still runs: a runtime's hook error,
// or an installer's log. It goes to stderr only: a runtime reads a hook's stdout
// as a decision, and a removed command must never be taken for one.
const (
	removedHookNote    = `gatekeeper hook claude-code was removed: delete the hook entries whose command runs "gatekeeper hook claude-code" from the Claude Code settings files that register it (user, project or local settings.json); see docs/SETUP.md, "Migrating off the Claude Code hook adapter"`
	removedInstallNote = `gatekeeper hooks-install was removed and edits nothing: stop calling it from any script or installer that runs it, and delete by hand the entries it wrote earlier to the Claude Code settings.json; see docs/SETUP.md, "Migrating off the Claude Code hook adapter"`
)

// removedHookLine is removedHookNote, plus a warning when the entry had the
// adapter run another hook through --compose: that hook no longer runs, and its
// refusals with it. The path is quoted so that no control character in it
// reaches a terminal; it is only printed, never opened or run.
func removedHookLine(args []string) string {
	for i, a := range args {
		name, path, joined := strings.Cut(a, "=")
		if name != "--compose" && name != "-compose" {
			continue
		}
		if !joined && i+1 < len(args) {
			path = args[i+1]
		}
		if path != "" {
			return removedHookNote + fmt.Sprintf("; the hook at %q, which this entry ran through --compose, no longer runs since the new version was installed and has to be registered on its own", path)
		}
		break
	}
	return removedHookNote
}

// explicitSocket resolves the issuer socket for a client that must not guess:
// the flag, else identity.socket_path from the config, else an error. Unlike
// issue-session it has no built-in default, so a launcher can never quietly
// talk to a socket nobody named. Both follow the order and the path check of
// pickSocket.
func explicitSocket(flagValue, cfgPath string) (string, error) {
	return resolveSocket(flagValue, cfgPath, "")
}

// runHook dispatches `gatekeeper hook <adapter> ...`. It returns the process
// exit code. No path here exits 2: a runtime reads 2 from a hook as a blocking
// verdict, and a verdict is not gatekeeper's to give. The removed claude-code
// adapter exits 1, which a runtime reports without blocking.
func runHook(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: gatekeeper hook process [flags]")
		return 1
	}
	switch args[0] {
	case "claude-code":
		fmt.Fprintln(stderr, removedHookLine(args[1:]))
		return 1
	case "process":
		if err := runHookProcess(args[1:], stdout); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stderr, "unknown hook adapter %q\n", args[0])
	return 1
}

// runHookProcess is the process adapter for a launcher that starts a runtime as
// a subprocess: it issues a session before exec and prints the assignment the
// child's environment needs. It fails loudly, with a non-zero exit, because the
// launcher is the one to decide what a runtime without an identity may do. When
// the issuer path withholds the identity, stdout carries only the contract's
// unavailability signal; a usage error prints nothing.
func runHookProcess(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("hook process", flag.ContinueOnError)
	socket := fs.String("socket", "", "issuer unix socket (required unless --config names one)")
	cfgPath := fs.String("config", "", "config file whose identity.socket_path names the socket")
	definition := fs.String("definition", "", "definition the child runs as")
	origin := fs.String("origin", "", "origin: scheduled, loop, trigger, agent or driven (a session a human drives; never graded human)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *origin == "human" {
		return hook.ErrOriginHuman
	}
	sock, err := explicitSocket(*socket, *cfgPath)
	if err != nil {
		return err
	}
	line, err := hook.ProcessAssignment(identity.Client{Socket: sock, Timeout: hookCallTimeout}, *definition, *origin)
	if err != nil {
		// A withheld identity is signalled on stdout and still fails: the exit
		// stays non-zero so a launcher keyed on it is unchanged.
		var w *hook.WithheldError
		if errors.As(err, &w) {
			if _, werr := fmt.Fprintln(stdout, w.Signal()); werr != nil {
				return fmt.Errorf("hook process: write signal: %w (after %v)", werr, err)
			}
		}
		return fmt.Errorf("hook process: %w", err)
	}
	if _, err := fmt.Fprintln(stdout, line); err != nil {
		return fmt.Errorf("hook process: write assignment: %w", err)
	}
	return nil
}

// runRenderAgent writes a definition in a runtime's native agent format.
func runRenderAgent(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("render-agent", flag.ContinueOnError)
	runtimeName := fs.String("runtime", "", "runtime whose native format to write: claude-code (required)")
	defsDir := fs.String("definitions-dir", "", "resolve the argument as a definition name in this directory instead of a file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *runtimeName != "claude-code" {
		return fmt.Errorf("--runtime %q is not supported; the supported runtime is claude-code", *runtimeName)
	}
	if fs.NArg() != 1 {
		return errors.New("render-agent takes exactly one definition (a file path, or a name with --definitions-dir)")
	}
	raw, err := hook.ReadDefinition(*defsDir, fs.Arg(0))
	if err != nil {
		return fmt.Errorf("render-agent: %w", err)
	}
	out, err := hook.RenderClaudeCode(raw)
	if err != nil {
		return fmt.Errorf("render-agent: %w", err)
	}
	_, err = stdout.Write(out)
	return err
}
