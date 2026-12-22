package config

import (
	"strings"
	"testing"
)

// A removed identity key loads with one warning. A removed attestation key
// refuses at load, through the same loader mint and serve use, naming every
// removed key the config carries, the migrate command and the migration
// section. Keys that only appear in a comment or a value do neither.
func TestRemovedIdentityKeysWarning(t *testing.T) {
	cases := []struct {
		name, body, want string
		// refusedKeys, when set, are the keys the load refusal must name.
		refusedKeys      []string
	}{
		{name: "none", body: "identity:\n  key_path: /k\n"},
		{name: "one", body: "identity:\n  key_path: /k\n  operator_uid: 1000\n",
			want: "identity: deprecated config key(s) operator_uid have no effect; serve issues no human assertions"},
		{name: "all three", body: "identity:\n  key_path: /k\n  operator_roles: [reader]\n  operator_name: example-operator\n  operator_uid: 1000\n",
			want: "identity: deprecated config key(s) operator_uid, operator_name, operator_roles have no effect; serve issues no human assertions"},
		{name: "key text only in a comment", body: "identity:\n  key_path: /k\n  # operator_uid: 1000\n"},
		{name: "key text only in a value", body: "identity:\n  key_path: /k\n  issuer: operator_uid\n"},
		{name: "empty value still counts", body: "identity:\n  key_path: /k\n  operator_name:\n",
			want: "identity: deprecated config key(s) operator_name have no effect; serve issues no human assertions"},
		{name: "attestation.sidecar", body: "attestation:\n  sidecar:\n    dir: d\n    file_prefix: p-\n    session_id_env: V\n",
			refusedKeys: []string{"attestation.sidecar"}},
		{name: "attestation.sidecars", body: "attestation:\n  sidecars:\n    - dir: d\n      file_prefix: p-\n      session_id_env: V\n",
			refusedKeys: []string{"attestation.sidecars"}},
		{name: "allow_os_user true", body: "attestation:\n  allow_os_user: true\n", refusedKeys: []string{"attestation.allow_os_user"}},
		{name: "allow_os_user false", body: "attestation:\n  allow_os_user: false\n", refusedKeys: []string{"attestation.allow_os_user"}},
		{name: "empty removed attestation value still counts", body: "attestation:\n  sidecar:\n", refusedKeys: []string{"attestation.sidecar"}},
		{name: "all three next to a configured block", body: "attestation:\n  configured:\n    type: env\n    source: V\n  allow_os_user: true\n  sidecar: {}\n  sidecars: []\n",
			refusedKeys: []string{"attestation.sidecar", "attestation.sidecars", "attestation.allow_os_user"}},
		{name: "removed attestation key only in a comment", body: "attestation:\n  # sidecar: {}\n  configured:\n    type: env\n    source: V\n"},
		{name: "removed attestation key only in a value", body: "attestation:\n  configured:\n    type: env\n    source: sidecars\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.refusedKeys == nil {
				if got := loadIdentity(t, c.body).RemovedIdentityKeysWarning(); got != c.want {
					t.Fatalf("got %q, want %q", got, c.want)
				}
				return
			}
			path := writeTemp(t, c.body)
			_, err := Load(path)
			if err == nil {
				t.Fatal("Load accepted a removed attestation key")
			}
			for _, want := range append([]string{"gatekeeper config migrate --config " + path, "docs/SETUP.md", "Migrating off the sidecar and OS-user providers"}, c.refusedKeys...) {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %s", err, want)
				}
			}
		})
	}
}
