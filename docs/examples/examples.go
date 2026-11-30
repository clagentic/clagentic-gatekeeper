// Package examples embeds the shipped example files, so the binary renders the
// serve unit from the same bytes the documentation links to.
package examples

import _ "embed"

// ServeUnit is docs/examples/clagentic-gatekeeper.service.
//
//go:embed clagentic-gatekeeper.service
var ServeUnit string
