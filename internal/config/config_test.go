package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return p
}

func TestLoad_FullConfig(t *testing.T) {
	path := writeTemp(t, `
github:
  owner: myorg
  api_base: https://api.example.com

broker:
  type: openbao
  endpoint: https://bao.example.com
  auth: approle

token:
  ttl_minutes: 30

roles:
  builder:
    app_id_path: secret/gk/builder/app-id
    installation_id_path: secret/gk/builder/install-id
    private_key_path: secret/gk/builder/key
    entitled_identities:
      - example-caller-one
      - example-caller-two
    app_slug: clagentic-builder
    app_slug_path: secret/gk/builder/app-slug
  custom:
    app_id_path: secret/gk/custom/app-id
    installation_id_path: secret/gk/custom/install-id
    private_key_path: secret/gk/custom/key
    permissions:
      contents: write
      issues: read

attestation:
  configured:
    type: env
    source: GATEKEEPER_ATTESTED_IDENTITY
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.GitHub.Owner != "myorg" {
		t.Errorf("GitHub.Owner = %q, want %q", cfg.GitHub.Owner, "myorg")
	}
	if cfg.GitHub.APIBase != "https://api.example.com" {
		t.Errorf("GitHub.APIBase = %q, want %q", cfg.GitHub.APIBase, "https://api.example.com")
	}
	if cfg.Broker.Type != "openbao" {
		t.Errorf("Broker.Type = %q, want %q", cfg.Broker.Type, "openbao")
	}
	if cfg.Broker.Endpoint != "https://bao.example.com" {
		t.Errorf("Broker.Endpoint = %q, want %q", cfg.Broker.Endpoint, "https://bao.example.com")
	}
	if cfg.Broker.Auth != "approle" {
		t.Errorf("Broker.Auth = %q, want %q", cfg.Broker.Auth, "approle")
	}
	if cfg.Token.TTLMinutes != 30 {
		t.Errorf("Token.TTLMinutes = %d, want 30", cfg.Token.TTLMinutes)
	}

	builder, ok := cfg.Roles["builder"]
	if !ok {
		t.Fatal("Roles[builder] not found")
	}
	if builder.AppIDPath != "secret/gk/builder/app-id" {
		t.Errorf("builder.AppIDPath = %q, want %q", builder.AppIDPath, "secret/gk/builder/app-id")
	}
	if builder.InstallationIDPath != "secret/gk/builder/install-id" {
		t.Errorf("builder.InstallationIDPath = %q, want %q", builder.InstallationIDPath, "secret/gk/builder/install-id")
	}
	if builder.PrivateKeyPath != "secret/gk/builder/key" {
		t.Errorf("builder.PrivateKeyPath = %q, want %q", builder.PrivateKeyPath, "secret/gk/builder/key")
	}
	wantEntitled := []string{"example-caller-one", "example-caller-two"}
	if len(builder.EntitledIdentities) != len(wantEntitled) {
		t.Fatalf("builder.EntitledIdentities = %v, want %v", builder.EntitledIdentities, wantEntitled)
	}
	for i, want := range wantEntitled {
		if builder.EntitledIdentities[i] != want {
			t.Errorf("builder.EntitledIdentities[%d] = %q, want %q", i, builder.EntitledIdentities[i], want)
		}
	}
	if builder.AppSlug != "clagentic-builder" {
		t.Errorf("builder.AppSlug = %q, want %q", builder.AppSlug, "clagentic-builder")
	}
	if builder.AppSlugPath != "secret/gk/builder/app-slug" {
		t.Errorf("builder.AppSlugPath = %q, want %q", builder.AppSlugPath, "secret/gk/builder/app-slug")
	}

	custom, ok := cfg.Roles["custom"]
	if !ok {
		t.Fatal("Roles[custom] not found")
	}
	if custom.Permissions["contents"] != "write" {
		t.Errorf("custom.Permissions[contents] = %q, want %q", custom.Permissions["contents"], "write")
	}
	if custom.Permissions["issues"] != "read" {
		t.Errorf("custom.Permissions[issues] = %q, want %q", custom.Permissions["issues"], "read")
	}
	// "custom" declares no entitlement or App-slug settings — the schema
	// leaves both optional-with-safe-default (zero value), and it is
	// internal/mint's job to fail closed on the zero value rather than
	// config assuming a default that opens access.
	if len(custom.EntitledIdentities) != 0 {
		t.Errorf("custom.EntitledIdentities = %v, want empty (not declared in config)", custom.EntitledIdentities)
	}
	if custom.AppSlug != "" || custom.AppSlugPath != "" {
		t.Errorf("custom.AppSlug/AppSlugPath = %q/%q, want both empty (not declared in config)", custom.AppSlug, custom.AppSlugPath)
	}

	if cfg.Attestation.Configured.Type != "env" {
		t.Errorf("Attestation.Configured.Type = %q, want %q", cfg.Attestation.Configured.Type, "env")
	}
	if cfg.Attestation.Configured.Source != "GATEKEEPER_ATTESTED_IDENTITY" {
		t.Errorf("Attestation.Configured.Source = %q, want %q", cfg.Attestation.Configured.Source, "GATEKEEPER_ATTESTED_IDENTITY")
	}
}

func TestLoad_Defaults(t *testing.T) {
	// api_base omitted → defaults to https://api.github.com
	// ttl_minutes omitted → defaults to 60
	path := writeTemp(t, `
github:
  owner: testorg

broker:
  type: env

roles: {}
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.GitHub.APIBase != defaultAPIBase {
		t.Errorf("GitHub.APIBase = %q, want %q (default)", cfg.GitHub.APIBase, defaultAPIBase)
	}
	// attestation omitted entirely → zero-value config, meaning both
	// providers are disabled and a mint with no assertion is refused.
	if cfg.Attestation.Configured.Type != "" {
		t.Errorf("Attestation.Configured.Type = %q, want %q (default, disabled)", cfg.Attestation.Configured.Type, "")
	}

	if cfg.Token.TTLMinutes != defaultTTLMinutes {
		t.Errorf("Token.TTLMinutes = %d, want %d (default)", cfg.Token.TTLMinutes, defaultTTLMinutes)
	}
}

// TestLoad_ExampleConfigParses guards against config.example.yaml drifting
// out of sync with the schema (e.g. a future field rename breaking the
// shipped reference file silently, since Load does not reject unknown
// keys).
func TestLoad_ExampleConfigParses(t *testing.T) {
	path := filepath.Join("..", "..", "config.example.yaml")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%q) returned error: %v", path, err)
	}
	if cfg.SchemaVersion != 2 {
		t.Errorf("SchemaVersion = %d, want 2", cfg.SchemaVersion)
	}

	// lr-0ae541: the shipped example's a2a_mapping stanza is commented out —
	// the reference config must load with A2AMapping empty, proving the
	// stanza is genuinely additive/off-by-default rather than merely
	// documented as such.
	if len(cfg.A2AMapping) != 0 {
		t.Errorf("A2AMapping = %v, want empty (example stanza is commented out)", cfg.A2AMapping)
	}
}

// TestLoad_A2AMapping verifies the OPTIONAL a2a_mapping stanza (lr-0ae541)
// parses identity -> {role, audiences} entries.
func TestLoad_A2AMapping(t *testing.T) {
	path := writeTemp(t, `
github:
  owner: myorg

broker:
  type: env

roles: {}

a2a_mapping:
  peer-agent-alpha:
    role: peer-builder
    audiences:
      - peer-project-x
      - peer-project-y
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	ent, ok := cfg.A2AMapping["peer-agent-alpha"]
	if !ok {
		t.Fatal("A2AMapping[peer-agent-alpha] not found")
	}
	if ent.Role != "peer-builder" {
		t.Errorf("A2AMapping[peer-agent-alpha].Role = %q, want %q", ent.Role, "peer-builder")
	}
	wantAudiences := []string{"peer-project-x", "peer-project-y"}
	if len(ent.Audiences) != len(wantAudiences) {
		t.Fatalf("A2AMapping[peer-agent-alpha].Audiences = %v, want %v", ent.Audiences, wantAudiences)
	}
	for i, want := range wantAudiences {
		if ent.Audiences[i] != want {
			t.Errorf("A2AMapping[peer-agent-alpha].Audiences[%d] = %q, want %q", i, ent.Audiences[i], want)
		}
	}
}

// TestLoad_A2AMappingAbsent verifies AC 4's config-shape half: a config with
// no a2a_mapping stanza at all loads with a nil/empty A2AMapping, matching
// the fail-closed default a2apolicy.NewPolicy expects for "no A2A mapping
// configured."
func TestLoad_A2AMappingAbsent(t *testing.T) {
	path := writeTemp(t, `
github:
  owner: myorg

broker:
  type: env

roles: {}
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if len(cfg.A2AMapping) != 0 {
		t.Errorf("A2AMapping = %v, want empty (stanza not configured)", cfg.A2AMapping)
	}
}

// TestLoad_A2AProvider verifies the OPTIONAL a2a_provider stanza (lr-890fae)
// parses the OpenBao B3 issuance surface and its per-role mapping.
func TestLoad_A2AProvider(t *testing.T) {
	path := writeTemp(t, `
github:
  owner: myorg

broker:
  type: openbao
  endpoint: https://bao.example.com
  auth: approle

roles: {}

a2a_provider:
  endpoint: https://bao.example.com
  assertion_private_key_path: secret/gatekeeper/a2a/assertion-private-key
  issuer: gatekeeper-example-issuer
  assertion_ttl_seconds: 300
  auth_mount: a2a-jwt
  roles:
    peer-builder:
      auth_role: a2a-role
      oidc_role: a2a-oidc-role
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if !cfg.A2AProvider.Enabled() {
		t.Fatal("A2AProvider.Enabled() = false, want true for a fully configured stanza")
	}
	if cfg.A2AProvider.Endpoint != "https://bao.example.com" {
		t.Errorf("A2AProvider.Endpoint = %q, want %q", cfg.A2AProvider.Endpoint, "https://bao.example.com")
	}
	if cfg.A2AProvider.AssertionPrivateKeyPath != "secret/gatekeeper/a2a/assertion-private-key" {
		t.Errorf("A2AProvider.AssertionPrivateKeyPath = %q, want %q", cfg.A2AProvider.AssertionPrivateKeyPath, "secret/gatekeeper/a2a/assertion-private-key")
	}
	if cfg.A2AProvider.Issuer != "gatekeeper-example-issuer" {
		t.Errorf("A2AProvider.Issuer = %q, want %q", cfg.A2AProvider.Issuer, "gatekeeper-example-issuer")
	}
	if cfg.A2AProvider.AssertionTTLSeconds != 300 {
		t.Errorf("A2AProvider.AssertionTTLSeconds = %d, want 300", cfg.A2AProvider.AssertionTTLSeconds)
	}
	if cfg.A2AProvider.AuthMount != "a2a-jwt" {
		t.Errorf("A2AProvider.AuthMount = %q, want %q", cfg.A2AProvider.AuthMount, "a2a-jwt")
	}
	roleCfg, ok := cfg.A2AProvider.Roles["peer-builder"]
	if !ok {
		t.Fatal("A2AProvider.Roles[peer-builder] not found")
	}
	if roleCfg.AuthRole != "a2a-role" {
		t.Errorf("Roles[peer-builder].AuthRole = %q, want %q", roleCfg.AuthRole, "a2a-role")
	}
	if roleCfg.OIDCRole != "a2a-oidc-role" {
		t.Errorf("Roles[peer-builder].OIDCRole = %q, want %q", roleCfg.OIDCRole, "a2a-oidc-role")
	}
}

// TestLoad_A2AProviderAbsent verifies the byte-identical-behavior AC (AC5):
// a config with no a2a_provider stanza at all loads with a zero-value,
// disabled A2AProviderConfig — the GitHub-domain path is unaffected.
func TestLoad_A2AProviderAbsent(t *testing.T) {
	path := writeTemp(t, `
github:
  owner: myorg

broker:
  type: env

roles: {}
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.A2AProvider.Enabled() {
		t.Error("A2AProvider.Enabled() = true, want false for an absent stanza")
	}
	if len(cfg.A2AProvider.Roles) != 0 {
		t.Errorf("A2AProvider.Roles = %v, want empty", cfg.A2AProvider.Roles)
	}
}

// TestA2AProviderConfig_PartialConfigNotEnabled asserts a partially
// configured provider (one of the three required fields missing) is treated
// as NOT enabled — fail closed with a config error rather than an attempt
// that cannot succeed.
func TestA2AProviderConfig_PartialConfigNotEnabled(t *testing.T) {
	cases := []A2AProviderConfig{
		{AssertionPrivateKeyPath: "secret/x", AuthMount: "a2a-jwt"},         // missing Endpoint
		{Endpoint: "https://bao.example.com", AuthMount: "a2a-jwt"},         // missing AssertionPrivateKeyPath
		{Endpoint: "https://bao.example.com", AssertionPrivateKeyPath: "x"}, // missing AuthMount
	}
	for i, c := range cases {
		if c.Enabled() {
			t.Errorf("case %d: Enabled() = true, want false for partial config %+v", i, c)
		}
	}
}

func TestLoad_MissingFile(t *testing.T) {
	_, err := Load("/nonexistent/path/config.yaml")
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestLoad_InvalidYAML(t *testing.T) {
	path := writeTemp(t, "not: valid: yaml: [unclosed")
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid YAML, got nil")
	}
}
