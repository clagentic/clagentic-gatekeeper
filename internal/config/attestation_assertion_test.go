package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadYAML(t *testing.T, body string) *Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestConfiguredIDSources(t *testing.T) {
	cfg := loadYAML(t, "attestation:\n  configured:\n    type: env\n    source: EXAMPLE_SUBJECT\n    agent_id_source: EXAMPLE_INSTANCE\n    session_id_source: EXAMPLE_SESSION\n")
	c := cfg.Attestation.Configured
	if c.AgentIDSource != "EXAMPLE_INSTANCE" || c.SessionIDSource != "EXAMPLE_SESSION" {
		t.Errorf("configured = %+v", c)
	}

	for _, tc := range []struct{ name, body, key string }{
		{"agent file", "type: file\n    source: /etc/example/id\n    agent_id_source: V", "agent_id_source"},
		{"session file", "type: file\n    source: /etc/example/id\n    session_id_source: V", "session_id_source"},
		{"agent no type", "agent_id_source: V", "agent_id_source"},
		{"session no type", "session_id_source: V", "session_id_source"},
	} {
		p := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(p, []byte("attestation:\n  configured:\n    "+tc.body+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%s: Load error = %v, want one naming %s", tc.name, err, tc.key)
		}
	}
}

func TestAssertionAbsentByDefaultAndOSUserOff(t *testing.T) {
	cfg := loadYAML(t, "broker:\n  type: env\n")
	if cfg.Attestation.Assertion != nil {
		t.Error("assertion is configured without an attestation.assertion section")
	}
	if cfg.Attestation.OSUserAllowed() {
		t.Error("the OS-user provider must be off when allow_os_user is unset")
	}
}

func TestAllowOSUserTrueOptsIn(t *testing.T) {
	cfg := loadYAML(t, "attestation:\n  allow_os_user: true\n")
	if !cfg.Attestation.OSUserAllowed() {
		t.Error("allow_os_user: true was not honoured")
	}
}

func TestAssertionEmptyMappingEnablesLocalOnly(t *testing.T) {
	cfg := loadYAML(t, "attestation:\n  assertion: {}\n")
	if cfg.Attestation.Assertion == nil || len(cfg.Attestation.Assertion.Issuers) != 0 {
		t.Errorf("assertion = %+v, want enabled with no extra issuers", cfg.Attestation.Assertion)
	}
}

func TestAssertionIssuersAndAllowOSUserParse(t *testing.T) {
	cfg := loadYAML(t, `
attestation:
  allow_os_user: false
  assertion:
    issuers:
      - iss: https://issuer.example
      - iss: urn:example:other
        jwks: /etc/example/jwks.json
roles:
  merger:
    min_grade: workload
`)
	if cfg.Attestation.OSUserAllowed() {
		t.Error("allow_os_user: false was not honoured")
	}
	is := cfg.Attestation.Assertion.Issuers
	if len(is) != 2 || is[0].Iss != "https://issuer.example" || is[1].JWKS != "/etc/example/jwks.json" {
		t.Errorf("issuers = %+v", is)
	}
	if cfg.Roles["merger"].MinGrade != "workload" {
		t.Errorf("min_grade = %q", cfg.Roles["merger"].MinGrade)
	}
}
