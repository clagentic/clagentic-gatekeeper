package attestation

import (
	"fmt"
)

// ChainConfig carries the deployment-specific settings for the attestation
// chain: the optional identity assertion layer and the configured provider.
type ChainConfig struct {
	// Assertion is the already-built assertion provider (NewAssertionProvider),
	// or nil when the deployment configures none. It is tried before the
	// configured provider.
	Assertion Provider

	Configured ConfiguredConfig
}

// NewChain builds the fixed-order Resolver: assertion (when configured), then
// the configured provider. Any layer is omitted from the chain, not stubbed,
// when its config is absent, so a chain with neither resolves nothing and
// Resolve returns ErrNoIdentity.
func NewChain(cfg ChainConfig) (*Resolver, error) {
	var providers []Provider

	if cfg.Assertion != nil {
		providers = append(providers, cfg.Assertion)
	}

	configured, err := NewConfiguredProvider(cfg.Configured)
	if err != nil {
		return nil, fmt.Errorf("attestation: build configured provider: %w", err)
	}
	if configured != nil {
		providers = append(providers, configured)
	}

	return NewResolver(providers...), nil
}
