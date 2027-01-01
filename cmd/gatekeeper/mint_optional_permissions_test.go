package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// ghAnswer is one answer of the stand-in to a token request. Status 0 drops the
// connection, which the client sees as a transport failure.
type ghAnswer struct {
	status int
	body   string
}

func granted(permissions string) ghAnswer {
	return ghAnswer{http.StatusCreated, `{"token":"` + recToken + `","expires_at":"2099-01-01T00:00:00Z","permissions":` + permissions + `}`}
}

func refused(status int, message string) ghAnswer {
	return ghAnswer{status, `{"message":"` + message + `"}`}
}

// scriptedGitHub answers token requests in order and keeps the permissions and
// repositories each one asked for.
type scriptedGitHub struct {
	mu      sync.Mutex
	answers []ghAnswer
	asked   []map[string]string
	repos   [][]string
}

func (g *scriptedGitHub) script(answers []ghAnswer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.answers, g.asked, g.repos = answers, nil, nil
}

func (g *scriptedGitHub) requests() []map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.asked
}

func (g *scriptedGitHub) repositories() [][]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.repos
}

func (g *scriptedGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Permissions  map[string]string `json:"permissions"`
		Repositories []string          `json:"repositories"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked = append(g.asked, body.Permissions)
	g.repos = append(g.repos, body.Repositories)
	answer := ghAnswer{http.StatusTeapot, `{"message":"unscripted request"}`}
	if n := len(g.asked); n <= len(g.answers) {
		answer = g.answers[n-1]
	}
	if answer.status == 0 {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("X-GitHub-Request-Id", "REQ-"+string(rune('0'+len(g.asked))))
	w.WriteHeader(answer.status)
	io.WriteString(w, answer.body) //nolint:errcheck
}

// The mint command against a stand-in GitHub: what each role asks for, how
// often, and what stdout, stderr and the mint record say about the result.
func TestRunMint_OptionalPermissions(t *testing.T) {
	g := &scriptedGitHub{}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)

	t.Setenv(recAppIDEnv, "12345")
	t.Setenv(recInstallEnv, "67890")
	t.Setenv(recKeyEnv, generateTestPEM(t))
	t.Setenv(recSlugEnv, "record-app")
	t.Setenv(recIdentEnv, recIdentity)

	required := map[string]string{"contents": "write", "pull_requests": "write"}
	combined := map[string]string{"contents": "write", "pull_requests": "write", "checks": "read", "statuses": "read"}
	full := granted(`{"contents":"write","pull_requests":"write","checks":"read","statuses":"read","metadata":"read"}`)
	bare := granted(`{"contents":"write","pull_requests":"write","metadata":"read"}`)
	denied := refused(http.StatusForbidden, "Resource not accessible by integration")
	invalid := refused(http.StatusUnprocessableEntity, "The permissions requested are not granted to this installation")
	bothMissing := []string{"checks", "statuses"}
	const leftOut = "mint: optional permissions left out of the token: checks, statuses (GitHub refused the first request: HTTP "

	for _, tc := range []struct {
		name        string
		role        string // empty means merger
		permissions string // a permissions block in the config, inline YAML
		answers     []ghAnswer
		wantAsked   []map[string]string
		wantStderr  string // stderr after the audit line every one of these mints writes
		wantMissing []string
		wantErr     []string
	}{
		{name: "both granted", answers: []ghAnswer{full}, wantAsked: []map[string]string{combined}},
		{name: "422 refusal", answers: []ghAnswer{invalid, bare}, wantAsked: []map[string]string{combined, required},
			wantStderr: leftOut + "422, request id REQ-1)\n", wantMissing: bothMissing},
		{name: "403 refusal", answers: []ghAnswer{denied, bare}, wantAsked: []map[string]string{combined, required},
			wantStderr: leftOut + "403, request id REQ-1)\n", wantMissing: bothMissing},
		{name: "one optional granted", answers: []ghAnswer{granted(`{"contents":"write","pull_requests":"write","checks":"read"}`)},
			wantAsked: []map[string]string{combined}, wantStderr: "mint: optional permissions not in the token: statuses\n", wantMissing: []string{"statuses"}},
		{name: "no optional granted", answers: []ghAnswer{bare}, wantAsked: []map[string]string{combined},
			wantStderr: "mint: optional permissions not in the token: checks, statuses\n", wantMissing: bothMissing},
		{name: "repository not in installation", answers: []ghAnswer{refused(422, "There is at least one repository that does not exist or is not accessible to the parent installation")},
			wantAsked: []map[string]string{combined}, wantErr: []string{"REPO_NOT_IN_INSTALLATION", "request id REQ-1"}},
		{name: "refused twice", answers: []ghAnswer{denied, refused(422, "second answer")}, wantAsked: []map[string]string{combined, required},
			wantErr: []string{"422", "second answer", "REQ-2"}},
		{name: "server error", answers: []ghAnswer{refused(502, "bad gateway")}, wantAsked: []map[string]string{combined}, wantErr: []string{"502"}},
		{name: "transport failure", answers: []ghAnswer{{}}, wantAsked: []map[string]string{combined}, wantErr: []string{"call GitHub API"}},
		{name: "builder", role: "builder", answers: []ghAnswer{denied},
			wantAsked: []map[string]string{{"contents": "write", "pull_requests": "write", "issues": "write", "workflows": "write"}}, wantErr: []string{"403"}},
		{name: "reviewer", role: "reviewer", answers: []ghAnswer{denied},
			wantAsked: []map[string]string{{"contents": "read", "pull_requests": "write"}}, wantErr: []string{"403"}},
		{name: "security", role: "security", answers: []ghAnswer{denied},
			wantAsked: []map[string]string{{"contents": "read", "pull_requests": "write", "issues": "read"}}, wantErr: []string{"403"}},
		{name: "reader", role: "reader", answers: []ghAnswer{denied},
			wantAsked: []map[string]string{{"contents": "read", "pull_requests": "read", "issues": "read"}}, wantErr: []string{"403"}},
		{name: "merger with a permissions block", permissions: "{contents: write, pull_requests: write}", answers: []ghAnswer{denied},
			wantAsked: []map[string]string{required}, wantErr: []string{"403"}},
		{name: "builder with a permissions block", role: "builder", permissions: "{contents: read}", answers: []ghAnswer{invalid},
			wantAsked: []map[string]string{{"contents": "read"}}, wantErr: []string{"422"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := tc.role
			if role == "" {
				role = "merger"
			}
			block := ""
			if tc.permissions != "" {
				block = "    permissions: " + tc.permissions + "\n"
			}
			sink := filepath.Join(t.TempDir(), "mints.jsonl")
			cfg := writeTempConfig(t, "mint_record_path: "+sink+`
github:
  owner: testorg
  api_base: `+srv.URL+`
broker:
  type: env
attestation:
  configured:
    type: env
    source: `+recIdentEnv+`
roles:
  `+role+`:
    app_id_path: `+recAppIDEnv+`
    installation_id_path: `+recInstallEnv+`
    private_key_path: `+recKeyEnv+`
    entitled_identities:
      - `+recIdentity+`
    app_slug: record-app
    app_slug_path: `+recSlugEnv+`
`+block)

			for _, asJSON := range []bool{false, true} {
				g.script(tc.answers)
				args := []string{"--role", role, "--config", cfg}
				if asJSON {
					args = append(args, "--json")
				}
				res := runMintCaptured(t, args...)

				if got := g.requests(); !reflect.DeepEqual(got, tc.wantAsked) {
					t.Errorf("json=%v: requests asked %v, want %v", asJSON, got, tc.wantAsked)
				}
				audit, rest, _ := strings.Cut(res.stderr, "\n")
				if !strings.HasPrefix(audit, "mint audit: ") || rest != tc.wantStderr {
					t.Errorf("json=%v: stderr = %q, want the audit line then %q", asJSON, res.stderr, tc.wantStderr)
				}
				switch {
				case tc.wantErr != nil:
					if res.err == nil || res.stdout != "" {
						t.Fatalf("json=%v: err = %v, stdout = %q, want a failed mint", asJSON, res.err, res.stdout)
					}
					for _, want := range tc.wantErr {
						if !strings.Contains(res.err.Error(), want) {
							t.Errorf("json=%v: error %q lacks %q", asJSON, res.err, want)
						}
					}
				case res.err != nil:
					t.Fatalf("json=%v: %v", asJSON, res.err)
				case asJSON:
					var out map[string]any
					if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
						t.Fatalf("stdout %q: %v", res.stdout, err)
					}
					var keys []string
					for k := range out {
						keys = append(keys, k)
					}
					slices.Sort(keys)
					if want := []string{"app_slug", "expires_at", "identity", "token"}; !slices.Equal(keys, want) || out["token"] != recToken {
						t.Errorf("stdout = %q, want keys %v", res.stdout, want)
					}
				case res.stdout != recToken+"\n":
					t.Errorf("stdout = %q, want the bare token", res.stdout)
				}
			}

			data, err := os.ReadFile(sink)
			if err != nil {
				t.Fatalf("read record: %v", err)
			}
			for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
				var rec struct {
					Requested map[string]string `json:"requested_permissions"`
					Missing   []string          `json:"missing_optional_permissions"`
				}
				if err := json.Unmarshal([]byte(line), &rec); err != nil {
					t.Fatalf("record %q: %v", line, err)
				}
				if !slices.Equal(rec.Missing, tc.wantMissing) || (tc.wantMissing == nil && strings.Contains(line, "missing_optional")) {
					t.Errorf("record names missing %v, want %v: %s", rec.Missing, tc.wantMissing, line)
				}
				if !reflect.DeepEqual(rec.Requested, tc.wantAsked[0]) {
					t.Errorf("record requested %v, want %v", rec.Requested, tc.wantAsked[0])
				}
			}
		})
	}
}

// Two roles on the same App: each token carries only its own role's permissions,
// and entitlement is checked per role.
func TestRunMint_TwoRolesOneApp(t *testing.T) {
	g := &scriptedGitHub{}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)

	t.Setenv(recAppIDEnv, "12345")
	t.Setenv(recInstallEnv, "67890")
	t.Setenv(recKeyEnv, generateTestPEM(t))
	t.Setenv(recSlugEnv, "record-app")
	t.Setenv(recIdentEnv, recIdentity)

	role := func(name, identity, extra string) string {
		return `
  ` + name + `:
    app_id_path: ` + recAppIDEnv + `
    installation_id_path: ` + recInstallEnv + `
    private_key_path: ` + recKeyEnv + `
    entitled_identities:
      - ` + identity + `
    app_slug: record-app
    app_slug_path: ` + recSlugEnv + extra
	}

	for _, tc := range []struct {
		name      string
		role      string
		creator   string // identity entitled to repository-creator
		wantAsked []map[string]string
		wantRepos [][]string
		wantErr   string
	}{
		{name: "creator gets exactly its block on one repository", role: "repository-creator", creator: recIdentity,
			wantAsked: []map[string]string{{"repository_creation": "write", "contents": "read"}},
			wantRepos: [][]string{{"service-template"}}},
		{name: "merger never asks to create", role: "merger", creator: recIdentity,
			wantAsked: []map[string]string{{"contents": "write", "pull_requests": "write", "checks": "read", "statuses": "read"}},
			wantRepos: [][]string{{"service-template"}}},
		{name: "not entitled to creator", role: "repository-creator", creator: "another-caller",
			wantErr: "not entitled to this role"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeTempConfig(t, `
github:
  owner: testorg
  api_base: `+srv.URL+`
broker:
  type: env
attestation:
  configured:
    type: env
    source: `+recIdentEnv+`
roles:`+role("merger", recIdentity, "")+
				role("repository-creator", tc.creator, `
    permissions:
      repository_creation: write
      contents: read
`))
			g.script([]ghAnswer{granted(`{"contents":"write","pull_requests":"write","checks":"read","statuses":"read"}`)})

			res := runMintCaptured(t, "--role", tc.role, "--repo", "testorg/service-template", "--config", cfg)

			if tc.wantErr == "" && res.err != nil {
				t.Fatalf("mint: %v", res.err)
			}
			if tc.wantErr != "" && (res.err == nil || !strings.Contains(res.err.Error(), tc.wantErr) || res.stdout != "") {
				t.Errorf("err = %v, stdout = %q, want a failed mint naming %q", res.err, res.stdout, tc.wantErr)
			}
			if got := g.requests(); !reflect.DeepEqual(got, tc.wantAsked) {
				t.Errorf("requests asked %v, want %v", got, tc.wantAsked)
			}
			if got := g.repositories(); !reflect.DeepEqual(got, tc.wantRepos) {
				t.Errorf("requests named repositories %v, want %v", got, tc.wantRepos)
			}
		})
	}
}
