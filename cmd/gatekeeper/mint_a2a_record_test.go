package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// mint-a2a appends one record per decision, permitted or refused, to
// mint_record_path; no token value reaches the file, and the summary counts the
// lines under mint-a2a.
func TestRunMintA2A_RecordsEveryDecision(t *testing.T) {
	const spawnEnv = "GATEKEEPER_TEST_A2A_RECORD_SPAWN"
	const keyEnv = "GATEKEEPER_TEST_A2A_RECORD_KEY"
	const issued = "openbao-issued-record-token"
	spawnDir := t.TempDir()
	t.Setenv(spawnEnv, "spawn-record-1")
	t.Setenv(keyEnv, generateTestPEM(t))
	writeSpawnSidecarFile(t, spawnDir, "spawn-record-1", "peer-agent-alpha")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/login"):
			w.Write([]byte(`{"auth":{"client_token":"s.record-client-token"}}`)) //nolint:errcheck
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/identity/oidc/token/"):
			w.Write([]byte(`{"data":{"token":"` + issued + `","ttl":300}}`)) //nolint:errcheck
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sink := filepath.Join(t.TempDir(), "mints.jsonl")
	cfg := writeTempConfig(t, `
mint_record_path: `+sink+`
github:
  owner: testorg
broker:
  type: env
roles: {}
attestation:
  sidecars:
    - dir: `+spawnDir+`
      file_prefix: spawn-
      session_id_env: `+spawnEnv+`
a2a_mapping:
  peer-agent-alpha:
    role: peer-builder
    audiences:
      - peer-project-x
a2a_provider:
  endpoint: `+srv.URL+`
  assertion_private_key_path: `+keyEnv+`
  issuer: gatekeeper-test-issuer
  auth_mount: a2a-jwt
  roles:
    peer-builder:
      auth_role: a2a-role
      oidc_role: a2a-oidc-role
`)

	var permitErr, refuseErr error
	captureStdout(t, func() {
		captureStderr(t, func() {
			permitErr = runMintA2A([]string{"--audience", "peer-project-x", "--config", cfg})
			refuseErr = runMintA2A([]string{"--audience", "not-an-audience", "--config", cfg})
		})
	})
	if permitErr != nil {
		t.Fatalf("permitted mint-a2a: %v", permitErr)
	}
	if refuseErr == nil {
		t.Fatal("want the unentitled audience refused")
	}

	data, err := os.ReadFile(sink)
	if err != nil {
		t.Fatalf("read sink: %v", err)
	}
	file := string(data)
	lines := strings.Split(strings.TrimSuffix(file, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 records, got %d: %q", len(lines), file)
	}
	for i, wants := range [][]string{
		{`"command":"mint-a2a"`, `"audience":"peer-project-x"`, `"subject":"peer-agent-alpha"`, `"outcome":"ok"`},
		{`"command":"mint-a2a"`, `"audience":"not-an-audience"`, `"subject":"peer-agent-alpha"`, `"outcome":"error"`, `"failure_category":"entitlement"`},
	} {
		for _, want := range wants {
			if !strings.Contains(lines[i], want) {
				t.Errorf("record %d lacks %s: %s", i, want, lines[i])
			}
		}
	}
	for _, secret := range []string{issued, "s.record-client-token", "BEGIN RSA PRIVATE KEY"} {
		if strings.Contains(file, secret) {
			t.Errorf("record file contains secret material %q", secret)
		}
	}

	var stdout, stderr bytes.Buffer
	if code := runMintRecord([]string{"summary", "--json", "--file", sink}, time.Now, &stdout, &stderr); code != 0 {
		t.Fatalf("summary exit %d: %s", code, stderr.String())
	}
	var sum recordSummary
	if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if len(sum.Commands) != 1 || sum.Commands[0].Command != "mint-a2a" || sum.Commands[0].Count != 2 || sum.Total != 2 {
		t.Errorf("summary = %+v, want two records under mint-a2a and none under mint", sum)
	}
}

// A record file that cannot be written leaves the mint-a2a result alone and
// names the failure on stderr.
func TestRunMintA2A_UnwritableRecordDoesNotChangeTheResult(t *testing.T) {
	const spawnEnv = "GATEKEEPER_TEST_A2A_RECORD_BAD_SPAWN"
	spawnDir := t.TempDir()
	t.Setenv(spawnEnv, "spawn-record-bad")
	writeSpawnSidecarFile(t, spawnDir, "spawn-record-bad", "unmapped-caller")
	bad := filepath.Join(t.TempDir(), "no-such-dir", "mints.jsonl")
	body := `
github:
  owner: testorg
broker:
  type: env
roles: {}
attestation:
  sidecars:
    - dir: ` + spawnDir + `
      file_prefix: spawn-
      session_id_env: ` + spawnEnv + `
a2a_provider:
  endpoint: https://openbao.invalid.example
  assertion_private_key_path: GATEKEEPER_TEST_A2A_KEY_UNSET
  issuer: gatekeeper-test-issuer
  auth_mount: a2a-jwt
  roles:
    peer-builder:
      auth_role: a2a-role
      oidc_role: a2a-oidc-role
`
	off := writeTempConfig(t, body)
	on := writeTempConfig(t, "mint_record_path: "+bad+"\n"+body)
	var offErr, onErr error
	captureStderr(t, func() { offErr = runMintA2A([]string{"--audience", "peer-project-x", "--config", off}) })
	stderr := captureStderr(t, func() { onErr = runMintA2A([]string{"--audience", "peer-project-x", "--config", on}) })
	if offErr == nil || onErr == nil || offErr.Error() != onErr.Error() {
		t.Errorf("record changed the result: off=%v on=%v", offErr, onErr)
	}
	if !strings.Contains(stderr, "mint record not written") || !strings.Contains(stderr, bad) {
		t.Errorf("stderr = %q, want the record failure naming %s", stderr, bad)
	}
}
