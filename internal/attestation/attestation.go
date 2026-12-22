// Package attestation resolves the ATTESTED invoking identity for a
// Gatekeeper caller: the identity a deployment's own attestation source
// vouches for, not a value the caller self-declares. It is the (1) layer of
// the three-layer trust model — attested invoking identity -> crew role
// (--caller) -> credential grantor — documented in tome #700. Binding layer
// (1)->(2) and fail-closed enforcement on mismatch are the consumer's job
// (forgejo-curl / guard-hook, lr-0029bf T2-fc/T3-gh); this package only
// resolves what the identity IS.
//
// Resolution order, per deployment:
//
//  0. Identity Assertion — when configured, the signed assertion delivered
//     through CLAGENTIC_IDENTITY_DIR is tried first. Unset delivery falls
//     through; any other failure is a hard error and no later provider runs.
//  1. Configured provider — a deployment points Resolver at its own
//     identity source (env var or file) via config.yaml. Once it answers, no
//     later layer is consulted: its identity is entitled or refused on its own.
//
// A caller neither layer identifies is refused with ErrNoIdentity. There is no
// fallback to the OS user or to a file a harness left behind.
//
// No agent names, org names, or other deployment-specific identities are
// hardcoded anywhere in this package (workspace rule 11 / build-to-share).
package attestation

import (
	"context"
	"fmt"
)

// Identity is the attested invoking identity resolved by a Provider.
type Identity struct {
	// Subject is the attested identity value (e.g. an agent name, a service
	// account, an OS username). Its meaning is defined by whichever Provider
	// resolved it, not by this package.
	Subject string
	// Source names the provider that resolved Subject ("assertion" or
	// "configured"). It is part of the trust decision: mint selects its
	// entitlement gate by it, and mint-a2a refuses any source but the assertion.
	Source string

	// Roles, Grade and Issuer are set by the assertion provider
	// (SourceAssertion). Roles is the assertion's role ceiling: mint and
	// mint-a2a grant a role only if it is listed. Grade is "workload" or "harness". Issuer is
	// the verified iss. The configured provider sets Grade to "harness" only.
	// Every other provider leaves all three empty.
	Roles  []string
	Grade  string
	Issuer string

	// InstanceID and SessionID are attribution ids a configured env identity
	// carries when the deployment names variables for them. They are empty
	// for an absent value (a main thread has no instance id) and for every
	// other provider. They are never part of the trust decision.
	InstanceID string
	SessionID  string
}

// Provider resolves the attested invoking identity from one identity
// source. A Provider that finds no identity returns ErrNoIdentity so
// Resolver can fall through to the next provider in order; any other error
// is treated as a hard failure of that provider.
type Provider interface {
	// Resolve returns the attested identity, or ErrNoIdentity if this
	// provider has no identity to offer for the current invocation.
	Resolve(ctx context.Context) (Identity, error)
}

// ErrNoIdentity is returned by a Provider when it has no identity to offer,
// signaling Resolver to fall through to the next provider in order. It is
// not a failure of the provider itself.
var ErrNoIdentity = fmt.Errorf("attestation: no identity available")

// ErrAssertionRequired is returned by a mint that crosses a trust boundary and
// accepts an Identity Assertion only, when none was delivered. It is a refusal,
// never a fallback to another identity source.
var ErrAssertionRequired = fmt.Errorf("attestation: an identity assertion is required and none was delivered; configure attestation.assertion and launch the caller with %s set", IdentityDirEnv)

// Resolver tries a fixed, ordered chain of Providers and returns the first
// attested identity found. The order is fixed by NewChain: assertion provider,
// then configured provider — a deployment customizes each layer's behavior (or
// omits it) via config, but never reorders the chain.
type Resolver struct {
	providers []Provider
}

// NewResolver builds a Resolver from an ordered provider chain. Callers
// construct the chain via config (see Config/NewChain in this package) so
// no provider is ever assumed to exist.
func NewResolver(providers ...Provider) *Resolver {
	return &Resolver{providers: providers}
}

// Resolve walks the provider chain in order and returns the first attested
// identity found. If every configured provider declines (ErrNoIdentity),
// Resolve returns ErrNoIdentity. Any non-ErrNoIdentity error from a
// provider is returned immediately as a hard failure — a misconfigured
// provider fails closed rather than silently falling through.
func (r *Resolver) Resolve(ctx context.Context) (Identity, error) {
	for _, p := range r.providers {
		id, err := p.Resolve(ctx)
		if err == nil {
			return id, nil
		}
		if err != ErrNoIdentity {
			return Identity{}, err
		}
	}
	return Identity{}, ErrNoIdentity
}
