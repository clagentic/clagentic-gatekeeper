// Package hook is the launcher-facing client half of the identity issuer: the
// process adapter, which asks the issuer socket for a session assertion before
// a launcher starts a runtime, and the renderer that writes a canonical
// definition in a runtime's native agent format. It never decides what an
// assertion grants and never holds a signing key.
//
// The package builds on every platform and talks to the issuer through
// identity.Client.
package hook

import "regexp"

// safeName admits the names a launcher passes to the issuer and a definition
// file is resolved from. It is stricter than the issuer's own pattern: the first
// character is alphanumeric, so no name can be a dot-name.
var safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
