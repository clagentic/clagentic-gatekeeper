package attestation_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/clagentic/clagentic-gatekeeper/internal/attestation"
)

func TestNewConfiguredProvider_None(t *testing.T) {
	p, err := attestation.NewConfiguredProvider(attestation.ConfiguredConfig{Type: attestation.ConfiguredNone})
	if err != nil {
		t.Fatalf("NewConfiguredProvider(none): unexpected error: %v", err)
	}
	if p != nil {
		t.Errorf("NewConfiguredProvider(none) = %v, want nil provider", p)
	}
}

func TestNewConfiguredProvider_UnknownType(t *testing.T) {
	_, err := attestation.NewConfiguredProvider(attestation.ConfiguredConfig{Type: "notatype", Source: "x"})
	if err == nil {
		t.Fatal("expected error for unknown configured provider type")
	}
}

func TestNewConfiguredProvider_MissingSource(t *testing.T) {
	t.Run("env", func(t *testing.T) {
		_, err := attestation.NewConfiguredProvider(attestation.ConfiguredConfig{Type: attestation.ConfiguredEnv})
		if err == nil {
			t.Fatal("expected error for env type without source")
		}
	})
	t.Run("file", func(t *testing.T) {
		_, err := attestation.NewConfiguredProvider(attestation.ConfiguredConfig{Type: attestation.ConfiguredFile})
		if err == nil {
			t.Fatal("expected error for file type without source")
		}
	})
}

func TestNewConfiguredProvider_FileRejectsIDSources(t *testing.T) {
	_, err := attestation.NewConfiguredProvider(attestation.ConfiguredConfig{Type: attestation.ConfiguredFile, Source: "/x", SessionIDSource: "V"})
	if err == nil {
		t.Fatal("expected error for file type with session_id_source")
	}
}

func TestPerSpawnResolverUsesConfiguredBeforeSidecar(t *testing.T) {
	t.Setenv("ATTESTATION_TEST_PS_VAR", "agent-x")
	cp, err := attestation.NewConfiguredProvider(attestation.ConfiguredConfig{Type: attestation.ConfiguredEnv, Source: "ATTESTATION_TEST_PS_VAR"})
	if err != nil {
		t.Fatal(err)
	}
	sidecar := failingProvider{}
	id, err := attestation.NewPerSpawnResolver(nil, cp, sidecar).Resolve(context.Background())
	if err != nil || id.Subject != "agent-x" {
		t.Fatalf("Resolve() = %+v, %v; want the configured identity without reading the sidecar", id, err)
	}
}

// failingProvider fails the test's resolve if it is ever consulted.
type failingProvider struct{}

func (failingProvider) Resolve(context.Context) (attestation.Identity, error) {
	return attestation.Identity{}, errors.New("sidecar consulted")
}

func TestConfiguredProvider_Env(t *testing.T) {
	const varName = "ATTESTATION_TEST_ENV_VAR_LR83549F"
	os.Unsetenv(varName)

	p, err := attestation.NewConfiguredProvider(attestation.ConfiguredConfig{
		Type:   attestation.ConfiguredEnv,
		Source: varName,
	})
	if err != nil {
		t.Fatalf("NewConfiguredProvider(env): unexpected error: %v", err)
	}

	t.Run("unset variable declines", func(t *testing.T) {
		_, err := p.Resolve(context.Background())
		if !errors.Is(err, attestation.ErrNoIdentity) {
			t.Fatalf("Resolve() error = %v, want ErrNoIdentity", err)
		}
	})

	t.Run("set variable resolves", func(t *testing.T) {
		t.Setenv(varName, "  agent-x  ")
		id, err := p.Resolve(context.Background())
		if err != nil {
			t.Fatalf("Resolve(): unexpected error: %v", err)
		}
		if id.Subject != "agent-x" {
			t.Errorf("Subject = %q, want %q", id.Subject, "agent-x")
		}
		if id.Source != "configured" {
			t.Errorf("Source = %q, want %q", id.Source, "configured")
		}
	})

	t.Run("ids and grade", func(t *testing.T) {
		const instVar, sessVar = "ATTESTATION_TEST_INSTANCE_VAR", "ATTESTATION_TEST_SESSION_VAR"
		ip, err := attestation.NewConfiguredProvider(attestation.ConfiguredConfig{
			Type: attestation.ConfiguredEnv, Source: varName, InstanceIDSource: instVar, SessionIDSource: sessVar,
		})
		if err != nil {
			t.Fatalf("NewConfiguredProvider: %v", err)
		}
		t.Setenv(varName, "agent-x")
		t.Setenv(instVar, "")
		t.Setenv(sessVar, "sess-1")
		id, err := ip.Resolve(context.Background())
		if err != nil || id.Grade != attestation.GradeHarness || id.InstanceID != "" || id.SessionID != "sess-1" {
			t.Fatalf("Resolve() = %+v, %v; want grade harness, no instance id, session id sess-1", id, err)
		}
		t.Setenv(instVar, "inst-1")
		if id, _ = ip.Resolve(context.Background()); id.InstanceID != "inst-1" {
			t.Errorf("InstanceID = %q, want inst-1", id.InstanceID)
		}
	})

	t.Run("empty variable declines", func(t *testing.T) {
		t.Setenv(varName, "   ")
		_, err := p.Resolve(context.Background())
		if !errors.Is(err, attestation.ErrNoIdentity) {
			t.Fatalf("Resolve() error = %v, want ErrNoIdentity", err)
		}
	})
}

func TestConfiguredProvider_File(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "identity")

	p, err := attestation.NewConfiguredProvider(attestation.ConfiguredConfig{
		Type:   attestation.ConfiguredFile,
		Source: path,
	})
	if err != nil {
		t.Fatalf("NewConfiguredProvider(file): unexpected error: %v", err)
	}

	t.Run("missing file declines", func(t *testing.T) {
		_, err := p.Resolve(context.Background())
		if !errors.Is(err, attestation.ErrNoIdentity) {
			t.Fatalf("Resolve() error = %v, want ErrNoIdentity", err)
		}
	})

	t.Run("existing file resolves trimmed contents", func(t *testing.T) {
		if err := os.WriteFile(path, []byte("  agent-y\n"), 0o600); err != nil {
			t.Fatalf("setup: write identity file: %v", err)
		}
		id, err := p.Resolve(context.Background())
		if err != nil {
			t.Fatalf("Resolve(): unexpected error: %v", err)
		}
		if id.Subject != "agent-y" {
			t.Errorf("Subject = %q, want %q", id.Subject, "agent-y")
		}
		if id.Source != "configured" {
			t.Errorf("Source = %q, want %q", id.Source, "configured")
		}
	})

	t.Run("empty file declines", func(t *testing.T) {
		if err := os.WriteFile(path, []byte("   \n"), 0o600); err != nil {
			t.Fatalf("setup: write identity file: %v", err)
		}
		_, err := p.Resolve(context.Background())
		if !errors.Is(err, attestation.ErrNoIdentity) {
			t.Fatalf("Resolve() error = %v, want ErrNoIdentity", err)
		}
	})
}
