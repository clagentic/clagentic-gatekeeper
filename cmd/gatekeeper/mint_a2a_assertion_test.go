//go:build unix

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

// quoteAllJSONStrings renders each string in ss as a JSON string literal,
// joined by commas — used to hand-construct a raw OpenBao {"errors":[...]}
// response body without importing encoding/json purely for a one-off test
// literal.
func quoteAllJSONStrings(ss []string) string {
	quoted := make([]string, len(ss))
	for i, s := range ss {
		quoted[i] = strconv.Quote(s)
	}
	return strings.Join(quoted, ",")
}

// a2aSubject is the actor the fixture's delivered assertion names: mint-a2a
// resolves its caller from the assertion alone.
const a2aSubject = "agent:example-builder"

// a2aConfig is a config for mint-a2a: the assertion provider trusting the
// fixture's issuer, an a2a_mapping entry for the delivered subject, and a
// fully configured a2a_provider reading its signing key from keyEnv.
func (f *assertionFixture) a2aConfig(attestationBlock, endpoint, keyEnv string) string {
	return "github:\n  owner: testorg\nbroker:\n  type: env\nroles: {}\n" + attestationBlock +
		"a2a_mapping:\n  \"" + a2aSubject + "\":\n    role: peer-builder\n    audiences:\n      - peer-project-x\n" +
		"a2a_provider:\n  endpoint: " + endpoint + "\n  assertion_private_key_path: " + keyEnv + "\n" +
		"  issuer: gatekeeper-test-issuer\n  auth_mount: a2a-jwt\n  roles:\n    peer-builder:\n      auth_role: a2a-role\n      oidc_role: a2a-oidc-role\n"
}

// A caller that delivered no assertion refuses with the named assertion-required
// error before issuance, whether the assertion provider is configured or not, and
// even when a configured identity would resolve for `gatekeeper mint`. No
// OpenBao stub exists, so reaching issuance would surface as a network error.
func TestRunMintA2A_NoAssertionRefusesNamingTheMissingAssertion(t *testing.T) {
	f := newAssertionFixture(t)
	os.Unsetenv("CLAGENTIC_IDENTITY_DIR")
	t.Setenv("GK_A2A_CONFIGURED_IDENTITY", a2aSubject)

	for name, block := range map[string]string{
		"assertion configured, none delivered": f.assertionBlock(),
		"assertion not configured":             "",
		"configured identity only":             "attestation:\n  configured:\n    type: env\n    source: GK_A2A_CONFIGURED_IDENTITY\n",
	} {
		path := writeTempConfig(t, f.a2aConfig(block, "https://openbao.invalid.example", "GATEKEEPER_TEST_A2A_KEY"))
		err := runMintA2A([]string{"--audience", "peer-project-x", "--config", path})
		if err == nil || !strings.Contains(err.Error(), "identity assertion is required") {
			t.Fatalf("%s: got %v, want a refusal naming the missing assertion", name, err)
		}
		if strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "no such host") {
			t.Fatalf("%s: runMintA2A reached the network before attestation refused: %v", name, err)
		}
	}
}

// An assertion delivered for a subject a2a_mapping does not list is refused by
// entitlement, before issuance.
func TestRunMintA2A_NotEntitledRefusesBeforeIssuance(t *testing.T) {
	f := newAssertionFixture(t)
	f.deliver("harness", "builder")
	path := writeTempConfig(t, strings.Replace(f.a2aConfig(f.assertionBlock(), "https://openbao.invalid.example", "GATEKEEPER_TEST_A2A_KEY"), a2aSubject, "agent:unmapped-caller", 1))

	err := runMintA2A([]string{"--audience", "peer-project-x", "--config", path})
	if err == nil || strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "no such host") {
		t.Fatalf("got %v, want a refusal before the network", err)
	}
	if !strings.Contains(err.Error(), "not entitled") {
		t.Errorf("runMintA2A error = %q, want it to name the entitlement denial", err.Error())
	}
}

// TestRunMintA2A_PermittedIssuesJSON is the end-to-end happy path: a delivered
// assertion attests the caller, a fully configured a2a_provider and an entitled
// a2a_mapping entry permit the request, and a stub OpenBao server stands in for
// the JWT-auth login + identity/oidc/token endpoints. Verifies --json emits
// {token, expires_at, subject} and default output stays the bare token string,
// mirroring runMint's own contract.
func TestRunMintA2A_PermittedIssuesJSON(t *testing.T) {
	const keyEnv = "GATEKEEPER_TEST_A2A_KEY_PERMIT"
	f := newAssertionFixture(t)
	f.deliver("harness", "builder")
	t.Setenv(keyEnv, generateTestPEM(t))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/login"):
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck
				"auth": map[string]string{"client_token": "s.test-client-token"},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/identity/oidc/token/"):
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck
				"data": map[string]any{"token": "openbao-issued-peer-token", "ttl": 300},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	path := writeTempConfig(t, f.a2aConfig(f.assertionBlock(), srv.URL, keyEnv))

	jsonOut := captureStdout(t, func() {
		captureStderr(t, func() {
			if err := runMintA2A([]string{"--audience", "peer-project-x", "--config", path, "--json"}); err != nil {
				t.Fatalf("runMintA2A --json unexpected error: %v", err)
			}
		})
	})

	var got struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
		Subject   string `json:"subject"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &got); err != nil {
		t.Fatalf("runMintA2A --json output is not valid JSON: %v\noutput: %q", err, jsonOut)
	}
	if got.Token != "openbao-issued-peer-token" {
		t.Errorf("json output token = %q, want %q", got.Token, "openbao-issued-peer-token")
	}
	if got.Subject != a2aSubject {
		t.Errorf("json output subject = %q, want %q", got.Subject, a2aSubject)
	}

	plainOut := captureStdout(t, func() {
		captureStderr(t, func() {
			if err := runMintA2A([]string{"--audience", "peer-project-x", "--config", path}); err != nil {
				t.Fatalf("runMintA2A (default) unexpected error: %v", err)
			}
		})
	})
	if strings.TrimSpace(plainOut) != "openbao-issued-peer-token" {
		t.Errorf("runMintA2A default output = %q, want bare token %q", strings.TrimSpace(plainOut), "openbao-issued-peer-token")
	}
}

// A config that still names a removed attestation key refuses at mint-a2a's
// own load, naming the key, before any network call.
func TestRunMintA2A_RemovedSidecarKeyRefused(t *testing.T) {
	f := newAssertionFixture(t)
	block := "attestation:\n  sidecars:\n    - dir: /var/example\n      file_prefix: spawn-\n      session_id_env: GATEKEEPER_TEST_FORMER_SPAWN\n"
	path := writeTempConfig(t, f.a2aConfig(block, "https://openbao.invalid.example", "GATEKEEPER_TEST_A2A_KEY"))

	err := runMintA2A([]string{"--audience", "peer-project-x", "--config", path})
	if err == nil || !strings.Contains(err.Error(), "attestation.sidecars") || !strings.Contains(err.Error(), "docs/SETUP.md") {
		t.Fatalf("got %v, want a refusal naming attestation.sidecars and the migration doc", err)
	}
}

// TestRunMintA2A_StderrAuditBoundedForOversizedOpenBaoErrorEnvelope is the
// full cross-boundary sink test MILLER's adjudication (lr-890fae comment
// #11) called for: a2atoken -> a2amint -> main.go's stderr Fprintf, not just
// an in-package or a2amint-package-boundary assertion. A stub OpenBao server
// returns an oversized (>200 byte joined) {"errors":[...]} envelope on the
// jwt-auth-login leg — the parsed-envelope branch of
// a2atoken.parseOpenBaoErrors, the specific branch the F1 defect left
// unbounded. Asserts the actual bytes printed to os.Stderr by main.go's
// audit hook are bounded, never an unbounded echo of the envelope.
func TestRunMintA2A_StderrAuditBoundedForOversizedOpenBaoErrorEnvelope(t *testing.T) {
	const keyEnv = "GATEKEEPER_TEST_A2A_SINK_KEY"
	f := newAssertionFixture(t)
	f.deliver("harness", "builder")
	t.Setenv(keyEnv, generateTestPEM(t))

	oversizedErrors := []string{
		strings.Repeat("audit-sink-detail-", 15),
		strings.Repeat("second-detail-", 15),
	}
	joined := strings.Join(oversizedErrors, "; ")
	if len(joined) < 200 {
		t.Fatalf("test setup error: joined envelope strings (%d bytes) must exceed the a2atoken truncation bound to exercise it", len(joined))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"errors":[%s]}`, quoteAllJSONStrings(oversizedErrors)) //nolint:errcheck
	}))
	defer srv.Close()

	path := writeTempConfig(t, f.a2aConfig(f.assertionBlock(), srv.URL, keyEnv))

	var runErr error
	stderrOut := captureStderr(t, func() {
		runErr = runMintA2A([]string{"--audience", "peer-project-x", "--config", path})
	})
	if runErr == nil {
		t.Fatal("runMintA2A: expected error propagated from issuance, got nil")
	}

	if !strings.Contains(stderrOut, "a2a mint audit:") {
		t.Fatalf("stderr output = %q, want it to contain the audit record line", stderrOut)
	}
	if strings.Contains(stderrOut, joined) {
		t.Fatalf("stderr audit output contains the full, untruncated joined OpenBao envelope strings: %q", stderrOut)
	}
	if !strings.Contains(stderrOut, "truncated") {
		t.Errorf("stderr audit output = %q, want it to carry the truncation marker for an oversized OpenBao errors[] envelope", stderrOut)
	}
	// Bounded per main.go's own documented expansion: maxRawBodyExcerpt (200
	// bytes) run through the audit line's %q verb (Go strconv.Quote
	// semantics) can expand roughly 4x on control-heavy input, plus the
	// fixed audit-line scaffolding (identity/role/audience/etc fields). 1500
	// bytes is comfortably above that worst case and still proves the line
	// is not an unbounded echo of an attacker/proxy-controlled body.
	if len(stderrOut) > 1500 {
		t.Errorf("stderr audit output is not bounded: %d bytes: %q", len(stderrOut), stderrOut)
	}
}
