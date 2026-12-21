package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stallingServer answers like OpenBao and GitHub do, except that the named
// request blocks until the client gives up.
type stallingServer struct{ srv *httptest.Server }

func newStallingServer(t *testing.T, stall string) *stallingServer {
	t.Helper()
	s := &stallingServer{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The server notices a client that hung up only once the body is read.
		io.Copy(io.Discard, r.Body) //nolint:errcheck
		switch {
		case strings.HasSuffix(r.URL.Path, "/auth/approle/login"):
			if stall == "login" {
				<-r.Context().Done()
				return
			}
			io.WriteString(w, `{"auth":{"client_token":"tok"}}`) //nolint:errcheck
		case strings.HasPrefix(r.URL.Path, "/v1/"):
			if stall == "read" {
				<-r.Context().Done()
				return
			}
			// The same value answers every path; the App id and installation id
			// are numeric, the slug matches the role's app_slug below.
			io.WriteString(w, `{"data":{"value":"`+brokerValue(r.URL.Path)+`"}}`) //nolint:errcheck
		default:
			if stall == "github" {
				<-r.Context().Done()
				return
			}
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"token":"ghs_deadline_test","expires_at":"2099-01-01T00:00:00Z","permissions":{"contents":"read"},"repository_selection":"all"}`) //nolint:errcheck
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func brokerValue(path string) string {
	switch {
	case strings.HasSuffix(path, "/app-id"), strings.HasSuffix(path, "/install-id"):
		return "12345"
	case strings.HasSuffix(path, "/slug"):
		return "deadline-app"
	}
	return deadlineTestPEM
}

var deadlineTestPEM string

// A stall in any phase ends the mint before the deadline plus a margin, names
// the phase and the elapsed time on stderr, and is recorded as a deadline
// failure; a normal mint is unchanged unless mint_phase_timing is set.
func TestRunMint_Deadline(t *testing.T) {
	deadlineTestPEM = strings.ReplaceAll(generateTestPEM(t), "\n", `\n`)
	const budget = 300 * time.Millisecond
	cases := []struct {
		name       string
		stall      string
		timing     bool
		wantPhase  string
		wantStderr []string
		noStderr   []string
	}{
		{name: "broker login stalls", stall: "login", wantPhase: "broker login"},
		{name: "broker read stalls", stall: "read", wantPhase: "broker read kv/app-id"},
		{name: "GitHub token POST stalls", stall: "github", wantPhase: "GitHub token POST"},
		{name: "normal mint prints no timing by default", noStderr: []string{"gatekeeper timing"}},
		{name: "normal mint prints one line per phase when timing is on", timing: true,
			wantStderr: []string{"gatekeeper timing: attestation ", "gatekeeper timing: broker login ", "gatekeeper timing: broker read kv/app-id ", "gatekeeper timing: GitHub token POST "}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newStallingServer(t, tc.stall)
			t.Setenv("BROKER_ROLE_ID", "role")
			t.Setenv("BROKER_SECRET_ID", "secret")
			t.Setenv(recIdentEnv, recIdentity)
			sink := filepath.Join(t.TempDir(), "mints.jsonl")
			cfg := writeTempConfig(t, fmt.Sprintf(`mint_record_path: %s
mint_deadline: %s
mint_phase_timing: %v
github:
  owner: testorg
  api_base: %s
broker:
  type: openbao
  endpoint: %s
  auth: approle
attestation:
  configured:
    type: env
    source: %s
roles:
  builder:
    app_id_path: kv/app-id
    installation_id_path: kv/install-id
    private_key_path: kv/key
    entitled_identities:
      - %s
    app_slug: deadline-app
    app_slug_path: kv/slug
`, sink, budget, tc.timing, s.srv.URL, s.srv.URL, recIdentEnv, recIdentity))

			start := time.Now()
			res := runMintCaptured(t, "--role", "builder", "--config", cfg)
			took := time.Since(start)

			if tc.stall == "" {
				if res.err != nil {
					t.Fatalf("normal mint failed: %v", res.err)
				}
			} else {
				if res.err == nil {
					t.Fatal("a stalled mint must fail")
				}
				if took > budget+time.Second {
					t.Errorf("mint took %s, want it to end near the %s deadline", took, budget)
				}
				want := "deadline of " + budget.String() + " exceeded in " + tc.wantPhase + " after "
				if !strings.Contains(res.err.Error(), want) {
					t.Errorf("error = %q, want it to contain %q", res.err, want)
				}
				data, err := os.ReadFile(sink)
				if err != nil {
					t.Fatalf("read record: %v", err)
				}
				if !strings.Contains(string(data), `"failure_category":"deadline"`) || strings.Contains(string(data), "ghs_deadline_test") {
					t.Errorf("record = %s, want a deadline failure with no token", data)
				}
			}
			for _, w := range tc.wantStderr {
				if !strings.Contains(res.stderr, w) {
					t.Errorf("stderr = %q, want it to contain %q", res.stderr, w)
				}
			}
			for _, w := range tc.noStderr {
				if strings.Contains(res.stderr, w) {
					t.Errorf("stderr = %q, want no %q", res.stderr, w)
				}
			}
		})
	}
}
