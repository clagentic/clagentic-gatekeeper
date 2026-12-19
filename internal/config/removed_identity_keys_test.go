package config

import (
	"strings"
	"testing"
)

func TestRemovedIdentityKeysWarning(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"none", "identity:\n  key_path: /k\n", ""},
		{"one", "identity:\n  key_path: /k\n  operator_uid: 1000\n",
			"identity: deprecated config key(s) operator_uid have no effect; serve issues no human assertions"},
		{"all three", "identity:\n  key_path: /k\n  operator_roles: [reader]\n  operator_name: example-operator\n  operator_uid: 1000\n",
			"identity: deprecated config key(s) operator_uid, operator_name, operator_roles have no effect; serve issues no human assertions"},
		{"key text only in a comment", "identity:\n  key_path: /k\n  # operator_uid: 1000\n", ""},
		{"key text only in a value", "identity:\n  key_path: /k\n  issuer: operator_uid\n", ""},
		{"empty value still counts", "identity:\n  key_path: /k\n  operator_name:\n",
			"identity: deprecated config key(s) operator_name have no effect; serve issues no human assertions"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := loadIdentity(t, c.body).RemovedIdentityKeysWarning(); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

// A config naming a removed attestation key refuses at load, through the same
// loader mint and serve use, naming every removed key it carries and the
// migration section. Keys that only appear in a comment or a value do not
// refuse.
func TestRemovedAttestationKeysRefuseAtLoad(t *testing.T) {
	cases := []struct {
		name, body string
		wantKeys   []string
	}{
		{"sidecar", "attestation:\n  sidecar:\n    dir: /d\n    file_prefix: p-\n    session_id_env: V\n", []string{"attestation.sidecar"}},
		{"sidecars", "attestation:\n  sidecars:\n    - dir: /d\n      file_prefix: p-\n      session_id_env: V\n", []string{"attestation.sidecars"}},
		{"allow_os_user true", "attestation:\n  allow_os_user: true\n", []string{"attestation.allow_os_user"}},
		{"allow_os_user false", "attestation:\n  allow_os_user: false\n", []string{"attestation.allow_os_user"}},
		{"empty value still counts", "attestation:\n  sidecar:\n", []string{"attestation.sidecar"}},
		{"all three next to a configured block", "attestation:\n  configured:\n    type: env\n    source: V\n  allow_os_user: true\n  sidecar: {}\n  sidecars: []\n",
			[]string{"attestation.sidecar", "attestation.sidecars", "attestation.allow_os_user"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(writeTemp(t, c.body))
			if err == nil {
				t.Fatal("Load accepted a removed attestation key")
			}
			for _, k := range c.wantKeys {
				if !strings.Contains(err.Error(), k) {
					t.Errorf("error %q does not name %s", err, k)
				}
			}
			if !strings.Contains(err.Error(), "docs/SETUP.md") || !strings.Contains(err.Error(), "Migrating off the sidecar and OS-user providers") {
				t.Errorf("error %q does not name the SETUP.md migration section", err)
			}
		})
	}

	for name, body := range map[string]string{
		"key text only in a comment": "attestation:\n  # sidecar: {}\n  configured:\n    type: env\n    source: V\n",
		"key text only in a value":   "attestation:\n  configured:\n    type: env\n    source: sidecars\n",
	} {
		t.Run(name, func(t *testing.T) {
			loadIdentity(t, body)
		})
	}
}
