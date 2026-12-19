package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/internal/config"
)

const configFixtureBase = `# top comment
github:
  owner: example-org   # owner comment
broker:
  type: env
roles:
  r:   # role comment
    app_id_path: a
    installation_id_path: b
    private_key_path: c
    entitled_identities: [agent:x]
    min_grade: harness
  s:
    app_id_path: a2
    installation_id_path: b2
    private_key_path: c2
`

const configFixtureConfigured = configFixtureBase + `attestation:
  configured:
    type: env
    source: SRC_VAR
    agent_id_source: AGENT_VAR
    session_id_source: SESSION_VAR
`

const configFixtureEnvOnly = configFixtureBase + `attestation:
  configured:
    type: env
    source: SRC_VAR
    agent_id_source: AGENT_VAR
`

// configFixtureRecordPath is an absolute path the tests only name; nothing is
// written there.
const configFixtureRecordPath = "/var/example/mints.jsonl"

// mint_record_path reads back as set once written, and as unset before.
func TestConfigGetMintRecordPath(t *testing.T) {
	for _, tc := range []struct{ name, fixture, out string }{
		{"unset", configFixtureBase, "(unset)\n"},
		{"set", configFixtureBase + "mint_record_path: " + configFixtureRecordPath + "\n", configFixtureRecordPath + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(p, []byte(tc.fixture), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			if code := runConfig([]string{"get", "--config", p, "mint_record_path"}, &stdout, &stderr); code != 0 || stdout.String() != tc.out {
				t.Errorf("exit %d, stdout %q, stderr %q; want %q", code, stdout.String(), stderr.String(), tc.out)
			}
		})
	}
}

// dirState is every entry of dir with its bytes and modification time.
func dirState(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := map[string]string{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := e.Info()
		st[e.Name()] = string(b) + "|" + fi.ModTime().Format(time.RFC3339Nano)
	}
	return st
}

func TestConfigSet(t *testing.T) {
	attestation4 := []string{
		"attestation.configured.type=env", "attestation.configured.source=SRC_VAR",
		"attestation.configured.agent_id_source=AGENT_VAR", "attestation.configured.session_id_source=SESSION_VAR",
	}
	roleR := func(c *config.Config) config.RoleConfig { return c.Roles["r"] }
	rows := []struct {
		name     string
		fixture  string
		symlink  bool
		args     []string
		readBack func(string) (*config.Config, error)
		code     int
		out      string // exact stdout
		errSub   string // substring of stderr
		changed  bool   // the file's bytes change and a backup is written
		keepsOld bool   // the file ends equal to its prior bytes after a restore
		after    func(t *testing.T, c *config.Config, file string)
	}{
		{name: "AC1 sets the four attestation keys", fixture: configFixtureBase, changed: true,
			args: append([]string{"set", "--config", "{cfg}"}, attestation4...),
			out: "attestation.configured.type: (unset) -> env\nattestation.configured.source: (unset) -> SRC_VAR\n" +
				"attestation.configured.agent_id_source: (unset) -> AGENT_VAR\nattestation.configured.session_id_source: (unset) -> SESSION_VAR\n",
			after: func(t *testing.T, c *config.Config, _ string) {
				if got := c.Attestation.Configured; got != (config.AttestationConfiguredConfig{Type: "env", Source: "SRC_VAR", AgentIDSource: "AGENT_VAR", SessionIDSource: "SESSION_VAR"}) {
					t.Errorf("configured = %+v", got)
				}
			}},
		{name: "AC2 the same set again is a no-op", fixture: configFixtureConfigured,
			args: append([]string{"set", "--config", "{cfg}"}, attestation4...),
			out: "attestation.configured.type: unchanged (env)\nattestation.configured.source: unchanged (SRC_VAR)\n" +
				"attestation.configured.agent_id_source: unchanged (AGENT_VAR)\nattestation.configured.session_id_source: unchanged (SESSION_VAR)\n"},
		{name: "AC3 check prints a pending change and writes nothing", fixture: configFixtureBase,
			args: append([]string{"set", "--config", "{cfg}", "--check"}, attestation4[:2]...),
			out:  "check: attestation.configured.type: (unset) -> env\ncheck: attestation.configured.source: (unset) -> SRC_VAR\n"},
		{name: "check with nothing pending exits 0", fixture: configFixtureConfigured,
			args: []string{"set", "--config", "{cfg}", "--check", "attestation.configured.type=env"},
			out:  "check: attestation.configured.type: unchanged (env)\n"},
		{name: "AC4 a list carries both subject forms in order", fixture: configFixtureBase, changed: true,
			args: []string{"set", "--config", "{cfg}", "roles.r.entitled_identities=[agent:x, x]"},
			out:  "roles.r.entitled_identities: [agent:x] -> [agent:x, x]\n",
			after: func(t *testing.T, c *config.Config, _ string) {
				if got := roleR(c).EntitledIdentities; !reflect.DeepEqual(got, []string{"agent:x", "x"}) {
					t.Errorf("entitled_identities = %v", got)
				}
			}},
		{name: "an empty list is allowed", fixture: configFixtureBase, changed: true,
			args: []string{"set", "--config", "{cfg}", "roles.r.entitled_identities=[]"},
			out:  "roles.r.entitled_identities: [agent:x] -> []\n"},
		{name: "a list on an absent key", fixture: configFixtureBase, changed: true,
			args: []string{"set", "--config", "{cfg}", "roles.s.entitled_identities=[a]"},
			out:  "roles.s.entitled_identities: (unset) -> [a]\n"},
		{name: "AC5 a duplicate list entry is refused", fixture: configFixtureBase, code: 1, errSub: "listed twice",
			args: []string{"set", "--config", "{cfg}", "roles.r.entitled_identities=[x, x]"}},
		{name: "AC5 a non-list value for a list key is refused", fixture: configFixtureBase, code: 1, errSub: "flow sequence",
			args: []string{"set", "--config", "{cfg}", "roles.r.entitled_identities=x"}},
		{name: "AC5 an empty list entry is refused", fixture: configFixtureBase, code: 1, errSub: "non-empty",
			args: []string{"set", "--config", "{cfg}", `roles.r.entitled_identities=[a, ""]`}},
		{name: "AC5 min_grade=bogus", fixture: configFixtureBase, code: 1, errSub: "roles.r.min_grade",
			args: []string{"set", "--config", "{cfg}", "roles.r.min_grade=bogus"}},
		{name: "mint_record_path is set with a backup", fixture: configFixtureBase, changed: true,
			args: []string{"set", "--config", "{cfg}", "mint_record_path=" + configFixtureRecordPath},
			out:  "mint_record_path: (unset) -> " + configFixtureRecordPath + "\n",
			after: func(t *testing.T, c *config.Config, _ string) {
				if c.MintRecordPath != configFixtureRecordPath {
					t.Errorf("mint_record_path = %q", c.MintRecordPath)
				}
			}},
		{name: "mint_record_path set again is a no-op", fixture: configFixtureBase + "mint_record_path: " + configFixtureRecordPath + "\n",
			args: []string{"set", "--config", "{cfg}", "mint_record_path=" + configFixtureRecordPath},
			out:  "mint_record_path: unchanged (" + configFixtureRecordPath + ")\n"},
		{name: "mint_record_path --if-unset keeps a value already set", fixture: configFixtureBase + "mint_record_path: /var/example/other.jsonl\n",
			args: []string{"set", "--config", "{cfg}", "--if-unset", "mint_record_path=" + configFixtureRecordPath},
			out:  "mint_record_path: unchanged (/var/example/other.jsonl)\n"},
		{name: "mint_record_path --if-unset sets an unset key", fixture: configFixtureBase, changed: true,
			args: []string{"set", "--config", "{cfg}", "--if-unset", "mint_record_path=" + configFixtureRecordPath},
			out:  "mint_record_path: (unset) -> " + configFixtureRecordPath + "\n"},
		{name: "mint_record_path relative is refused naming the key", fixture: configFixtureBase, code: 1, errSub: "mint_record_path",
			args: []string{"set", "--config", "{cfg}", "mint_record_path=rel/mints.jsonl"}},
		{name: "AC5 type=nope", fixture: configFixtureBase, code: 1, errSub: "attestation.configured.type",
			args: []string{"set", "--config", "{cfg}", "attestation.configured.type=nope"}},
		{name: "AC5 an unlisted key", fixture: configFixtureBase, code: 1, errSub: "supported keys",
			args: []string{"set", "--config", "{cfg}", "github.owner=other"}},
		{name: "AC5 a role not in the file", fixture: configFixtureBase, code: 1, errSub: "not in the file",
			args: []string{"set", "--config", "{cfg}", "roles.zz.min_grade=workload"}},
		{name: "AC5 type=file with agent_id_source set", fixture: configFixtureEnvOnly, code: 1, errSub: "agent_id_source",
			args: []string{"set", "--config", "{cfg}", "attestation.configured.type=file"}},
		{name: "AC5 type=file with a relative source", fixture: configFixtureBase, code: 1, errSub: "attestation.configured.source",
			args: []string{"set", "--config", "{cfg}", "attestation.configured.type=file", "attestation.configured.source=rel/path"}},
		{name: "AC5 a symlinked config", fixture: configFixtureBase, symlink: true, code: 1, errSub: "symlink",
			args: []string{"set", "--config", "{cfg}", "roles.r.min_grade=workload"}},
		{name: "AC5 a key twice", fixture: configFixtureBase, code: 1, errSub: "twice",
			args: []string{"set", "--config", "{cfg}", "roles.r.min_grade=workload", "roles.r.min_grade=harness"}},
		{name: "AC5 one bad key leaves the good one unwritten", fixture: configFixtureBase, code: 1, errSub: "attestation.configured.type",
			args: []string{"set", "--config", "{cfg}", "roles.r.min_grade=workload", "attestation.configured.type=nope"}},
		{name: "AC5 a missing --config is usage", fixture: configFixtureBase, code: 2,
			args: []string{"set", "roles.r.min_grade=workload"}},
		{name: "usage: no KEY=VALUE", fixture: configFixtureBase, code: 2, args: []string{"set", "--config", "{cfg}"}},
		{name: "usage: an argument without =", fixture: configFixtureBase, code: 2, args: []string{"set", "--config", "{cfg}", "roles.r.min_grade"}},
		{name: "usage: an unknown subcommand", fixture: configFixtureBase, code: 2, args: []string{"frob"}},
		{name: "usage: an unknown flag", fixture: configFixtureBase, code: 2, args: []string{"set", "--config", "{cfg}", "--nope", "a=b"}},
		{name: "AC5 a config file that is absent", fixture: "", code: 1, errSub: "not found",
			args: []string{"set", "--config", "{cfg}", "roles.r.min_grade=workload"}},
		{name: "AC6 comments survive a changing set", fixture: configFixtureBase, changed: true,
			args: []string{"set", "--config", "{cfg}", "roles.r.min_grade=workload"},
			out:  "roles.r.min_grade: harness -> workload\n",
			after: func(t *testing.T, c *config.Config, file string) {
				for _, want := range []string{"# top comment", "# owner comment", "# role comment"} {
					if !strings.Contains(file, want) {
						t.Errorf("comment %q lost:\n%s", want, file)
					}
				}
				if roleR(c).MinGrade != "workload" {
					t.Errorf("min_grade = %q", roleR(c).MinGrade)
				}
			}},
		{name: "AC7 a read-back that disagrees restores the file", fixture: configFixtureBase, code: 1, keepsOld: true, errSub: "roles.r.min_grade",
			args: []string{"set", "--config", "{cfg}", "roles.r.min_grade=workload"},
			readBack: func(p string) (*config.Config, error) {
				c, err := config.Load(p)
				if err == nil {
					rc := c.Roles["r"]
					rc.MinGrade = "harness"
					c.Roles["r"] = rc
				}
				return c, err
			}},
		{name: "AC9 an empty scalar removes the key", fixture: configFixtureBase, changed: true,
			args: []string{"set", "--config", "{cfg}", "roles.r.min_grade="},
			out:  "roles.r.min_grade: harness -> (unset)\n",
			after: func(t *testing.T, c *config.Config, file string) {
				if strings.Contains(file, "min_grade") {
					t.Errorf("min_grade still in the file:\n%s", file)
				}
			}},
		{name: "AC9 an empty value on an absent key is unchanged", fixture: configFixtureBase,
			args: []string{"set", "--config", "{cfg}", "roles.s.min_grade="},
			out:  "roles.s.min_grade: unchanged ((unset))\n"},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "config.yaml")
			target := p
			if tc.fixture != "" {
				if tc.symlink {
					target = filepath.Join(dir, "real.yaml")
				}
				if err := os.WriteFile(target, []byte(tc.fixture), 0o640); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(target, 0o640); err != nil {
					t.Fatal(err)
				}
				if tc.symlink {
					if err := os.Symlink(target, p); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.readBack != nil {
				prev := configReadBack
				configReadBack = tc.readBack
				t.Cleanup(func() { configReadBack = prev })
			}
			args := make([]string, len(tc.args))
			for i, a := range tc.args {
				args[i] = strings.ReplaceAll(a, "{cfg}", p)
			}
			before := dirState(t, dir)
			var stdout, stderr bytes.Buffer
			code := runConfig(args, &stdout, &stderr)

			if code != tc.code {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tc.code, stderr.String())
			}
			if tc.errSub != "" && !strings.Contains(stderr.String(), tc.errSub) {
				t.Errorf("stderr %q lacks %q", stderr.String(), tc.errSub)
			}
			if tc.code != 0 && stdout.Len() != 0 {
				t.Errorf("a refusal printed to stdout: %q", stdout.String())
			}
			if tc.code == 0 && stdout.String() != tc.out {
				t.Errorf("stdout:\n%s\nwant:\n%s", stdout.String(), tc.out)
			}
			after := dirState(t, dir)
			switch {
			case tc.keepsOld:
				if !strings.HasPrefix(after["config.yaml"], tc.fixture+"|") {
					t.Errorf("the file was not restored")
				}
			case !tc.changed:
				if !reflect.DeepEqual(before, after) {
					t.Errorf("the directory changed:\nbefore %v\nafter  %v", before, after)
				}
			default:
				backups := 0
				for n := range after {
					if strings.HasPrefix(n, "config.yaml.bak-") {
						backups++
					}
				}
				if len(after) != 2 || backups != 1 {
					t.Fatalf("want the config and one backup, got %d entries, %d backups", len(after), backups)
				}
				for n, content := range after {
					if strings.HasPrefix(n, "config.yaml.bak-") {
						if !strings.HasPrefix(content, tc.fixture+"|") {
							t.Errorf("the backup does not hold the prior bytes")
						}
						if fi, _ := os.Stat(filepath.Join(dir, n)); fi.Mode().Perm() != 0o640 {
							t.Errorf("backup mode %v", fi.Mode().Perm())
						}
					}
				}
				if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
					t.Errorf("file mode %v, want 0640", fi.Mode().Perm())
				}
			}
			if tc.after != nil {
				c, err := config.Load(p)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := os.ReadFile(p)
				tc.after(t, c, string(b))
			}
		})
	}
}

func TestConfigGet(t *testing.T) {
	rows := []struct {
		name    string
		args    []string
		code    int
		out     string
		jsonOut map[string]any
		errSub  string
	}{
		{name: "AC8 json lists every readable key", args: []string{"get", "--config", "{cfg}", "--json"},
			jsonOut: map[string]any{
				"attestation.configured.type": "env", "attestation.configured.source": "SRC_VAR",
				"attestation.configured.agent_id_source": "AGENT_VAR", "attestation.configured.session_id_source": "SESSION_VAR",
				"roles.r.entitled_identities": []any{"agent:x"}, "roles.r.min_grade": "harness",
				"roles.s.entitled_identities": nil, "roles.s.min_grade": nil,
			}},
		{name: "AC8 one key prints its value alone", args: []string{"get", "--config", "{cfg}", "roles.r.min_grade"}, out: "harness\n"},
		{name: "AC8 an absent key prints unset", args: []string{"get", "--config", "{cfg}", "roles.s.min_grade"}, out: "(unset)\n"},
		{name: "a list prints as a flow sequence", args: []string{"get", "--config", "{cfg}", "roles.r.entitled_identities"}, out: "[agent:x]\n"},
		{name: "several keys print KEY: VALUE", args: []string{"get", "--config", "{cfg}", "roles.r.min_grade", "attestation.configured.type"},
			out: "roles.r.min_grade: harness\nattestation.configured.type: env\n"},
		{name: "no key lists them in order", args: []string{"get", "--config", "{cfg}"},
			out: "attestation.configured.type: env\nattestation.configured.source: SRC_VAR\n" +
				"attestation.configured.agent_id_source: AGENT_VAR\nattestation.configured.session_id_source: SESSION_VAR\n" +
				"roles.r.entitled_identities: [agent:x]\nroles.r.min_grade: harness\n" +
				"roles.s.entitled_identities: (unset)\nroles.s.min_grade: (unset)\n"},
		{name: "json with one key", args: []string{"get", "--config", "{cfg}", "--json", "roles.r.min_grade"},
			jsonOut: map[string]any{"roles.r.min_grade": "harness"}},
		{name: "an unlisted key is refused", args: []string{"get", "--config", "{cfg}", "github.owner"}, code: 1, errSub: "supported keys"},
		{name: "a role not in the file is refused", args: []string{"get", "--config", "{cfg}", "roles.zz.min_grade"}, code: 1, errSub: "not in the file"},
		{name: "a missing --config is usage", args: []string{"get", "roles.r.min_grade"}, code: 2},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(p, []byte(configFixtureConfigured), 0o600); err != nil {
				t.Fatal(err)
			}
			args := make([]string, len(tc.args))
			for i, a := range tc.args {
				args[i] = strings.ReplaceAll(a, "{cfg}", p)
			}
			var stdout, stderr bytes.Buffer
			if code := runConfig(args, &stdout, &stderr); code != tc.code {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tc.code, stderr.String())
			}
			if tc.errSub != "" && !strings.Contains(stderr.String(), tc.errSub) {
				t.Errorf("stderr %q lacks %q", stderr.String(), tc.errSub)
			}
			if tc.jsonOut != nil {
				var got map[string]any
				if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
					t.Fatalf("stdout is not JSON: %v: %s", err, stdout.String())
				}
				if !reflect.DeepEqual(got, tc.jsonOut) {
					t.Errorf("json = %v, want %v", got, tc.jsonOut)
				}
				return
			}
			if tc.code == 0 && stdout.String() != tc.out {
				t.Errorf("stdout:\n%s\nwant:\n%s", stdout.String(), tc.out)
			}
		})
	}
}
