package attestation_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clagentic/clagentic-gatekeeper/internal/attestation"
)

// TestNewChain_Resolution is the chain's table: the configured provider
// answers when set, and every case that no layer identifies refuses with
// ErrNoIdentity rather than answering with the OS user or a file a former
// harness left behind.
func TestNewChain_Resolution(t *testing.T) {
	const configuredVar = "ATTESTATION_TEST_CHAIN_CONFIGURED"

	// plantFormerSidecar writes a real file where the former shipped example's
	// spawn entry read one: <temp dir>/spawn-<value of its id variable>.
	plantFormerSidecar := func(t *testing.T) {
		f, err := os.CreateTemp("", "spawn-*")
		if err != nil {
			t.Fatalf("setup: create former sidecar file: %v", err)
		}
		t.Cleanup(func() { os.Remove(f.Name()) })
		_, err = f.WriteString("from-former-file\n")
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			t.Fatalf("setup: write former sidecar file: %v", err)
		}
		t.Setenv("MY_HARNESS_SPAWN_ID", strings.TrimPrefix(filepath.Base(f.Name()), "spawn-"))
	}

	cases := []struct {
		name        string
		setup       func(t *testing.T)
		cfg         attestation.ChainConfig
		wantSubject string
		wantErr     error
	}{
		{
			name:        "configured identity answers",
			setup:       func(t *testing.T) { t.Setenv(configuredVar, "from-configured") },
			cfg:         attestation.ChainConfig{Configured: attestation.ConfiguredConfig{Type: attestation.ConfiguredEnv, Source: configuredVar}},
			wantSubject: "from-configured",
		},
		{
			name:    "configured source unset refuses",
			setup:   func(t *testing.T) { os.Unsetenv(configuredVar) },
			cfg:     attestation.ChainConfig{Configured: attestation.ConfiguredConfig{Type: attestation.ConfiguredEnv, Source: configuredVar}},
			wantErr: attestation.ErrNoIdentity,
		},
		{
			name:    "bare install refuses, never the OS user",
			setup:   func(t *testing.T) { t.Setenv(configuredVar, "") },
			cfg:     attestation.ChainConfig{},
			wantErr: attestation.ErrNoIdentity,
		},
		{
			name: "a file at a former sidecar path is not read",
			setup: func(t *testing.T) {
				plantFormerSidecar(t)
				os.Unsetenv(configuredVar)
			},
			cfg:     attestation.ChainConfig{Configured: attestation.ConfiguredConfig{Type: attestation.ConfiguredEnv, Source: configuredVar}},
			wantErr: attestation.ErrNoIdentity,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.setup(t)
			resolver, err := attestation.NewChain(c.cfg)
			if err != nil {
				t.Fatalf("NewChain: unexpected error: %v", err)
			}
			id, err := resolver.Resolve(context.Background())
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("Resolve() = %+v, %v; want %v", id, err, c.wantErr)
				}
				return
			}
			if err != nil || id.Subject != c.wantSubject || id.Source != attestation.SourceConfigured {
				t.Fatalf("Resolve() = %+v, %v; want subject %q from the configured provider", id, err, c.wantSubject)
			}
		})
	}
}

// TestNewChain_InvalidConfiguredType_FailsClosed verifies a misconfigured
// configured provider is a hard configuration error at construction time, not
// a silent fall-through.
func TestNewChain_InvalidConfiguredType_FailsClosed(t *testing.T) {
	_, err := attestation.NewChain(attestation.ChainConfig{
		Configured: attestation.ConfiguredConfig{Type: "not-a-real-type", Source: "x"},
	})
	if err == nil {
		t.Fatal("NewChain: expected error for invalid configured provider type")
	}
}
