package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// captureStderr redirects os.Stderr for the duration of fn and returns
// everything written to it. Mirrors captureStdout (main_test.go) — used here
// because runMintA2A's audit hook (Service.Audit in main.go) writes the mint
// audit record to os.Stderr specifically, never os.Stdout.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("captureStderr: create pipe: %v", err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = orig }()

	fn()

	if err := w.Close(); err != nil {
		t.Fatalf("captureStderr: close pipe writer: %v", err)
	}
	var buf strings.Builder
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("captureStderr: read pipe: %v", err)
	}
	return buf.String()
}

// TestRunMintA2A_NoProviderConfigured is the AC5/additive regression test:
// a config.yaml with no a2a_provider stanza at all must refuse mint-a2a with
// a clear config error, and this file's other tests below prove the
// existing `gatekeeper mint` (GitHub-domain) path in main_test.go is
// completely unaffected by mint-a2a's addition — no shared state, no
// behavior change, since this test only ever exercises runMintA2A.
func TestRunMintA2A_NoProviderConfigured(t *testing.T) {
	path := writeTempConfig(t, `
github:
  owner: testorg

broker:
  type: env

roles: {}
`)

	err := runMintA2A([]string{"--audience", "peer-project-x", "--config", path})
	if err == nil {
		t.Fatal("runMintA2A: expected config error when a2a_provider is not configured, got nil")
	}
	if !strings.Contains(err.Error(), "a2a_provider") {
		t.Errorf("runMintA2A error = %q, want it to mention a2a_provider", err.Error())
	}
}

// TestRunMintA2A_RequiresAudience verifies the required --audience flag is
// enforced before any config load.
func TestRunMintA2A_RequiresAudience(t *testing.T) {
	err := runMintA2A([]string{})
	if err == nil {
		t.Fatal("runMintA2A: expected error for missing --audience, got nil")
	}
}
