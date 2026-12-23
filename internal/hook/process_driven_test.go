//go:build linux

package hook

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// The process adapter forwards the driven origin to issue-session and still
// refuses human before any request is made.
func TestProcessAdapterAcceptsDrivenAndRefusesHuman(t *testing.T) {
	fake := newFakeIssuer(t)
	client := identity.Client{Socket: fake.Socket, Timeout: 2 * time.Second}

	line, err := ProcessAssignment(client, "example-builder", identity.OriginDriven)
	if err != nil {
		t.Fatal(err)
	}
	if want := EnvDir + "="; len(line) <= len(want) || line[:len(want)] != want {
		t.Fatalf("assignment %q", line)
	}
	reqs := fake.sessionRequests()
	if len(reqs) != 1 || reqs[0].Origin != identity.OriginDriven || reqs[0].Definition != "example-builder" {
		t.Fatalf("issue-session requests %+v", reqs)
	}

	if _, err := ProcessAssignment(client, "example-builder", "human"); !errors.Is(err, ErrOriginHuman) {
		t.Fatalf("origin human got %v", err)
	}
	if n := len(fake.sessionRequests()); n != 1 {
		t.Fatalf("human origin reached the issuer: %d requests", n)
	}
}

// An issuer that accepts the request and holds its answer cannot hold the caller
// past the client's timeout.
func TestProcessAdapterIsBoundedByTheClientTimeout(t *testing.T) {
	const hold, bound = 20 * time.Second, 10 * time.Second
	fake := newFakeIssuer(t)
	fake.mu.Lock()
	fake.answerAfter = hold
	fake.mu.Unlock()
	client := identity.Client{Socket: fake.Socket, Timeout: 300 * time.Millisecond}

	start := time.Now()
	line, err := ProcessAssignment(client, "example-builder", "")
	if took := time.Since(start); took > bound {
		t.Errorf("a slow issuer held the call for %s", took)
	}
	var w *WithheldError
	if line != "" || !errors.As(err, &w) || w.Reason != ReasonIssuerUnavailable {
		t.Fatalf("line %q, err %v", line, err)
	}
	// An unreachable issuer gives the same reason; only a timeout shows this one.
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("err = %v, want a timeout", err)
	}
}

// The assignment is placed in a child's environment, so a directory that is not
// a plain absolute path is withheld rather than escaped.
func TestProcessAdapterWithholdsAnUndeliverableDirectory(t *testing.T) {
	fake := newFakeIssuer(t)
	client := identity.Client{Socket: fake.Socket, Timeout: 2 * time.Second}
	for name, dir := range map[string]string{
		"space":        "/srv/spawn/a b",
		"semicolon":    "/srv/spawn/a;b",
		"dollar":       "/srv/spawn/$a",
		"backtick":     "/srv/spawn/`a`",
		"single quote": "/srv/spawn/a'b",
		"double quote": `/srv/spawn/a"b`,
		"brace":        "/srv/spawn/{a}",
		"glob":         "/srv/spawn/a*",
		"newline":      "/srv/spawn/a\nb",
		"relative":     "spawn/a",
		"not clean":    "/srv/spawn/../a",
		"final slash":  "/srv/spawn/a/",
	} {
		fake.answerDir = dir
		line, err := ProcessAssignment(client, "example-builder", "")
		var w *WithheldError
		if line != "" || !errors.As(err, &w) || w.Reason != ReasonIssuerUnavailable {
			t.Errorf("%s: line %q, err %v", name, line, err)
		}
	}
}
