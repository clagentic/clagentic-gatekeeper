package hook

import (
	"errors"
	"fmt"

	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// Issuer is the part of the issuer client the process adapter needs.
type Issuer interface {
	IssueSession(identity.SessionRequest) (*identity.Issued, error)
}

// ErrOriginHuman is the one message for a request that names origin human. The
// adapter never asks for, or synthesises, a human grade; it refuses before any
// request leaves the process.
var ErrOriginHuman = errors.New("origin human is never requested by the adapter")

// ProcessAssignment is the process adapter: a launcher that starts a runtime as
// a child asks for a session before exec and passes the returned assignment to
// the child's environment. The child then holds its assertion for its whole
// life with no per-command step.
//
// A launcher whose session a human drives passes origin driven: the issuer
// grades it workload like any other launched session, and whether a human is
// present stays a per-turn reading that this value is never evidence of.
//
// The assertion is bound by the issuer to the runtime above the requesting
// process, which for a launcher is the launcher itself. The adapter never
// requests a human grade.
func ProcessAssignment(is Issuer, definition, origin string) (string, error) {
	if origin == "human" {
		return "", ErrOriginHuman
	}
	req := identity.SessionRequest{Origin: origin}
	if definition != "" {
		if !safeName.MatchString(definition) {
			return "", fmt.Errorf("definition %q is not a plain name", definition)
		}
		req.Definition = definition
	}
	issued, err := is.IssueSession(req)
	if err != nil {
		return "", withheld(err)
	}
	if err := CheckDeliverable(issued.Dir); err != nil {
		return "", withheld(err)
	}
	return EnvDir + "=" + issued.Dir, nil
}

// EnvUnavailable is the optional launcher signal of the identity contract
// (section 6.1): why a launcher deliberately delivered no identity.
const EnvUnavailable = "CLAGENTIC_IDENTITY_UNAVAILABLE"

// Reason codes of the signal, the closed set of the identity contract.
const (
	ReasonOwnerUnsupported  = "owner_unsupported"
	ReasonIssuerUnavailable = "issuer_unavailable"
)

// WithheldError is a failure to obtain a deliverable assertion from the issuer.
// It is distinct from a usage error, which is the caller's to fix and withholds
// nothing.
type WithheldError struct {
	Reason string
	Err    error
}

func (e *WithheldError) Error() string { return e.Err.Error() }
func (e *WithheldError) Unwrap() error { return e.Err }

// Signal is the one stdout line a launcher applies when no assertion was
// delivered. It is never printed together with the directory line.
func (e *WithheldError) Signal() string { return EnvUnavailable + "=" + e.Reason }

// withheld classifies a failed issuance: an issuer that serves only another
// user is owner_unsupported; every other refusal, an unreachable issuer and an
// undeliverable directory are issuer_unavailable.
func withheld(err error) error {
	reason := ReasonIssuerUnavailable
	if ie, ok := identity.IsIssueError(err); ok && ie.Code == identity.CodePeerUIDRefused {
		reason = ReasonOwnerUnsupported
	}
	return &WithheldError{Reason: reason, Err: err}
}
