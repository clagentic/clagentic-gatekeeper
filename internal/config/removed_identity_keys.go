package config

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// removedIdentityKeys are identity keys an earlier release read and this one
// does not. They are listed in this order in the warning.
var removedIdentityKeys = []string{"operator_uid", "operator_name", "operator_roles"}

// removedKeysPresent returns the removed identity keys the decoded YAML
// document carries, whatever their values. The scan reads what the decoder
// produced, so a key named only inside a comment or a string value is not
// counted and a key that arrives through an anchor or merge key is.
func removedKeysPresent(data []byte) ([]string, error) {
	var doc struct {
		Identity map[string]yaml.Node `yaml:"identity"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var found []string
	for _, want := range removedIdentityKeys {
		if _, ok := doc.Identity[want]; ok {
			found = append(found, want)
		}
	}
	return found, nil
}

// removedAttestationKeys are attestation keys an earlier release read and this
// one refuses: the sidecar and OS-user providers they selected are gone, and a
// config that still names one would otherwise load and resolve identities
// differently than its author meant. Unlike removedIdentityKeys they stop the
// load.
var removedAttestationKeys = []string{"sidecar", "sidecars", "allow_os_user"}

// RemovedAttestationKeys returns the attestation keys Load refuses, so a
// migration that removes them from an existing config reads the same list.
func RemovedAttestationKeys() []string { return append([]string(nil), removedAttestationKeys...) }

// attestationMigrationDoc names where the migration is written down.
const attestationMigrationDoc = `docs/SETUP.md, section "Migrating off the sidecar and OS-user providers"`

// removedAttestationKeysPresent returns the removed attestation keys the
// decoded YAML document carries, whatever their values and in the order of
// removedAttestationKeys. Like removedKeysPresent it reads what the decoder
// produced, so a key named only in a comment is not counted and a key that
// arrives through an anchor or merge key is.
func removedAttestationKeysPresent(data []byte) ([]string, error) {
	var doc struct {
		Attestation map[string]yaml.Node `yaml:"attestation"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var found []string
	for _, want := range removedAttestationKeys {
		if _, ok := doc.Attestation[want]; ok {
			found = append(found, want)
		}
	}
	return found, nil
}

// removedAttestationKeysError is the refusal for a config that still carries
// removed attestation keys. It names every key and the migration section.
func removedAttestationKeysError(path string, keys []string) error {
	named := make([]string, len(keys))
	for i, k := range keys {
		named[i] = "attestation." + k
	}
	verb, object := "is", "it"
	if len(keys) > 1 {
		verb, object = "are", "them"
	}
	return fmt.Errorf("config %s: %s %s removed and no longer read; remove %s from the config (gatekeeper serve-install does it for an installed config), see %s",
		path, strings.Join(named, ", "), verb, object, attestationMigrationDoc)
}

// RemovedIdentityKeysWarning returns the single deprecation line for removed
// identity keys the config still carries, or "" when it carries none.
func (c *Config) RemovedIdentityKeysWarning() string {
	if len(c.removedIdentityKeys) == 0 {
		return ""
	}
	return fmt.Sprintf("identity: deprecated config key(s) %s have no effect; serve issues no human assertions",
		strings.Join(c.removedIdentityKeys, ", "))
}
