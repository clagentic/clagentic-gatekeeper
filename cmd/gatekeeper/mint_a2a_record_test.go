//go:build unix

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
	const keyEnv = "GATEKEEPER_TEST_A2A_RECORD_KEY"
	const issued = "openbao-issued-record-token"
	f := newAssertionFixture(t)
	f.deliver("harness", "peer-builder")
	t.Setenv(keyEnv, generateTestPEM(t))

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
	cfg := writeTempConfig(t, "mint_record_path: "+sink+"\n"+f.a2aConfig(f.assertionBlock(), srv.URL, keyEnv))

	noSection := writeTempConfig(t, "mint_record_path: "+sink+"\n"+f.a2aConfig("", srv.URL, keyEnv))

	var permitErr, refuseErr, noSectionErr, ceilingErr error
	captureStdout(t, func() {
		captureStderr(t, func() {
			permitErr = runMintA2A([]string{"--audience", "peer-project-x", "--config", cfg})
			refuseErr = runMintA2A([]string{"--audience", "not-an-audience", "--config", cfg})
			noSectionErr = runMintA2A([]string{"--audience", "peer-project-x", "--config", noSection})
			// The same subject, its assertion not carrying the mapped A2A role.
			f.deliver("harness", "builder")
			ceilingErr = runMintA2A([]string{"--audience", "peer-project-x", "--config", cfg})
		})
	})
	if permitErr != nil {
		t.Fatalf("permitted mint-a2a: %v", permitErr)
	}
	if refuseErr == nil {
		t.Fatal("want the unentitled audience refused")
	}
	if noSectionErr == nil || !strings.Contains(noSectionErr.Error(), "identity assertion is required") {
		t.Fatalf("no assertion section: got %v, want a refusal naming the missing assertion", noSectionErr)
	}

	if ceilingErr == nil || !strings.Contains(ceilingErr.Error(), a2aSubject) || !strings.Contains(ceilingErr.Error(), "peer-builder") {
		t.Fatalf("role not in the assertion: got %v, want a refusal naming the subject and the role", ceilingErr)
	}

	data, err := os.ReadFile(sink)
	if err != nil {
		t.Fatalf("read sink: %v", err)
	}
	file := string(data)
	lines := strings.Split(strings.TrimSuffix(file, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("want 4 records, got %d: %q", len(lines), file)
	}
	for i, wants := range [][]string{
		{`"command":"mint-a2a"`, `"audience":"peer-project-x"`, `"subject":"` + a2aSubject + `"`, `"outcome":"ok"`},
		{`"command":"mint-a2a"`, `"audience":"not-an-audience"`, `"subject":"` + a2aSubject + `"`, `"outcome":"error"`, `"failure_category":"entitlement"`},
		{`"command":"mint-a2a"`, `"audience":"peer-project-x"`, `"outcome":"error"`, `"failure_category":"config"`},
		{`"command":"mint-a2a"`, `"role":"peer-builder"`, `"subject":"` + a2aSubject + `"`, `"outcome":"error"`, `"failure_category":"entitlement"`},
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
	if len(sum.Commands) != 1 || sum.Commands[0].Command != "mint-a2a" || sum.Commands[0].Count != 4 || sum.Total != 4 {
		t.Errorf("summary = %+v, want four records under mint-a2a and none under mint", sum)
	}
}

// A record file that cannot be written leaves the mint-a2a result alone and
// names the failure on stderr.
func TestRunMintA2A_UnwritableRecordDoesNotChangeTheResult(t *testing.T) {
	f := newAssertionFixture(t)
	f.deliver("harness", "builder")
	bad := filepath.Join(t.TempDir(), "no-such-dir", "mints.jsonl")
	// The delivered subject is mapped to no audience, so both runs refuse.
	body := strings.Replace(f.a2aConfig(f.assertionBlock(), "https://openbao.invalid.example", "GATEKEEPER_TEST_A2A_KEY_UNSET"), a2aSubject, "agent:unmapped-caller", 1)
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
