package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/clagentic/clagentic-gatekeeper/internal/config"
	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// migrationFacts is what a config migration may know about the unit as it will
// be after the run.
type migrationFacts struct {
	// runtimeDirs are the unit's RuntimeDirectory= entries, relative to the
	// service manager's runtime root as the unit writes them.
	runtimeDirs []string
	// hasStateDir reports that the unit has StateDirectory= after the run.
	hasStateDir bool
}

// configMigration is one named, ordered release change to a config file. apply
// edits the parsed document in place and says whether it changed anything and
// why or why not. needsUnit marks a migration that reads migrationFacts, so
// only serve-install, which has a unit, can apply it; config migrate applies the
// others to any config file. Later releases add rows to configMigrations.
type configMigration struct {
	name      string
	apply     func(doc *yaml.Node, f migrationFacts) (changed bool, reason string)
	needsUnit bool
}

var configMigrations = []configMigration{
	{"spawn-root-volatile", migrateSpawnRootVolatile, true},
	{"remove-legacy-attestation-keys", migrateRemoveLegacyAttestationKeys, false},
}

// migrateRemoveLegacyAttestationKeys drops the attestation keys of the removed
// sidecar and OS-user providers (config.RemovedAttestationKeys: sidecar,
// sidecars, allow_os_user) from the document and names the ones it removed. A
// config that still names one refuses at load, so this runs before the build
// that refuses it reads the file. No other key or value changes, and a document
// without them is left as it is, so a second run writes nothing.
func migrateRemoveLegacyAttestationKeys(doc *yaml.Node, _ migrationFacts) (bool, string) {
	root := doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	attIdx := mapIndex(root, "attestation")
	if attIdx < 0 {
		return false, "attestation is not set"
	}
	att := root.Content[attIdx+1]
	if att.Kind == yaml.AliasNode {
		att = att.Alias
	}
	var removed []string
	for _, key := range config.RemovedAttestationKeys() {
		idx := mapIndex(att, key)
		if idx < 0 {
			continue
		}
		att.Content = append(att.Content[:idx], att.Content[idx+2:]...)
		removed = append(removed, "attestation."+key)
	}
	if len(removed) == 0 {
		return false, "attestation carries no removed key"
	}
	return true, fmt.Sprintf("removed %s (the sidecar and OS-user providers are gone; the mint chain is the assertion, then attestation.configured)", strings.Join(removed, ", "))
}

// systemdRuntimeRoot is where systemd creates RuntimeDirectory= entries for a
// system unit; it is part of systemd's contract, not a deployment path.
const systemdRuntimeRoot = "/run"

// mapIndex is the index of key in a mapping node's Content, or -1.
func mapIndex(m *yaml.Node, key string) int {
	if m == nil || m.Kind != yaml.MappingNode {
		return -1
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i
		}
	}
	return -1
}

// migrateSpawnRootVolatile drops an identity.spawn_root that lies inside the
// unit's RuntimeDirectory (or on a tmpfs or ramfs), so serve resolves its spawn
// root to $STATE_DIRECTORY/spawn. It needs the unit to have StateDirectory=
// after the run: without it the default would be the socket directory, which is
// the volatile place being left.
func migrateSpawnRootVolatile(doc *yaml.Node, f migrationFacts) (bool, string) {
	root := doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	idIdx := mapIndex(root, "identity")
	if idIdx < 0 {
		return false, "identity.spawn_root is not set"
	}
	ident := root.Content[idIdx+1]
	srIdx := mapIndex(ident, "spawn_root")
	if srIdx < 0 {
		return false, "identity.spawn_root is not set"
	}
	value := ident.Content[srIdx+1].Value
	var dirs []string
	for _, d := range f.runtimeDirs {
		dirs = append(dirs, filepath.Join(systemdRuntimeRoot, d))
	}
	getenv := func(k string) string {
		if k == "RUNTIME_DIRECTORY" {
			return strings.Join(dirs, ":")
		}
		return ""
	}
	volatile, why := identity.SpawnRootVolatile(value, getenv)
	if !volatile {
		return false, fmt.Sprintf("identity.spawn_root %s is persistent", value)
	}
	if !f.hasStateDir {
		return false, fmt.Sprintf("identity.spawn_root %s is volatile (%s) but the unit has no StateDirectory=, so removing it would leave the spawn root in the socket directory", value, why)
	}
	ident.Content = append(ident.Content[:srIdx], ident.Content[srIdx+2:]...)
	return true, fmt.Sprintf("identity.spawn_root %s is volatile (%s); removed so serve resolves <StateDirectory>/spawn", value, why)
}

// encodeConfig serialises a migrated document with two-space indentation, the
// shape of the shipped example config.
func encodeConfig(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
