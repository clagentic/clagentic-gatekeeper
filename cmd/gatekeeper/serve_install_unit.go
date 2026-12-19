package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/clagentic/clagentic-gatekeeper/docs/examples"
)

const (
	// serveInstallMarkerPrefix opens the first line of every file serve-install
	// writes; the rest of the line is the sha256 of the body that follows it.
	serveInstallMarkerPrefix = "# serve-install: sha256="
	// serveInstallDropInName is the drop-in serve-install owns beside a base unit
	// it will not rewrite.
	serveInstallDropInName = "50-serve-install.conf"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// markedFile is body behind its marker line.
func markedFile(body string) string {
	return serveInstallMarkerPrefix + sha256Hex([]byte(body)) + "\n" + body
}

// isManaged reports whether data is a file serve-install wrote and nobody has
// edited since: it opens with the marker and the marker's hash is its body's.
// No marker, or a different hash, is a locally edited file.
func isManaged(data string) bool {
	first, body, ok := strings.Cut(data, "\n")
	if !ok {
		return false
	}
	hash, ok := strings.CutPrefix(first, serveInstallMarkerPrefix)
	return ok && hash == sha256Hex([]byte(body))
}

// unitSetting is the last value of key in the unit text, or "".
func unitSetting(text, key string) string {
	val := ""
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			val = strings.TrimSpace(v)
		}
	}
	return val
}

// unitValues are the per-host values a unit carries.
type unitValues struct{ user, group, binary, config string }

// valuesFromUnit reads them from an installed unit: User= and Group= and the
// binary and --config argument of ExecStart=.
func valuesFromUnit(text string) unitValues {
	v := unitValues{user: unitSetting(text, "User"), group: unitSetting(text, "Group")}
	if fields := splitUnitArgs(unitSetting(text, "ExecStart")); len(fields) > 0 {
		v.binary = strings.TrimLeft(fields[0], "-+!:")
		v.config, _ = serveArgPaths(fields[1:])
		if v.config == "" {
			// The unit's environment is not read here, so a unit naming no --config
			// is taken to read the relative file, as before the default chain.
			v.config = legacyConfigPath
		}
	}
	return v
}

// splitUnitArgs splits a command line the way systemd does: words separated by
// whitespace, double or single quotes grouping a word, and a backslash escaping
// the next character (\s is a space, \n and \t their controls).
func splitUnitArgs(s string) []string {
	var words []string
	var cur strings.Builder
	inWord, quote := false, rune(0)
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			escaped = false
			switch r {
			case 's':
				r = ' '
			case 'n':
				r = '\n'
			case 't':
				r = '\t'
			}
			cur.WriteRune(r)
		case r == '\\':
			escaped, inWord = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words
}

// quoteUnitArg is v as one ExecStart word: unchanged unless it holds a space,
// quote or backslash, then double-quoted with those escaped.
func quoteUnitArg(v string) string {
	if !strings.ContainsAny(v, " \t\"'\\") {
		return v
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

// renderServeUnit is the shipped template with the host's values in User=,
// Group= and ExecStart=. The marker is not included.
func renderServeUnit(v unitValues) (string, error) {
	for name, val := range map[string]string{"user": v.user, "group": v.group, "binary": v.binary, "config": v.config} {
		bad := strings.ContainsAny(val, "\n\r")
		if name == "user" || name == "group" {
			bad = bad || strings.ContainsAny(val, " \t")
		}
		if val == "" || bad {
			return "", fmt.Errorf("unit %s %q must be non-empty and contain no line break (user and group no whitespace)", name, val)
		}
	}
	lines := strings.Split(examples.ServeUnit, "\n")
	seen := 0
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "User="):
			lines[i] = "User=" + v.user
		case strings.HasPrefix(line, "Group="):
			lines[i] = "Group=" + v.group
		case strings.HasPrefix(line, "ExecStart="):
			lines[i] = "ExecStart=" + quoteUnitArg(v.binary) + " serve --config " + quoteUnitArg(v.config)
		default:
			continue
		}
		seen++
	}
	if seen != 3 {
		return "", fmt.Errorf("the embedded unit template has %d of the User=, Group= and ExecStart= lines; want 3", seen)
	}
	return strings.Join(lines, "\n"), nil
}

// renderServeDropIn carries the release-required settings a base unit lacks,
// taken from the template so it stays the one source of truth.
func renderServeDropIn() string {
	var sb strings.Builder
	sb.WriteString("# Settings this release requires of the serve unit; see the template\n# docs/examples/clagentic-gatekeeper.service. Owned by gatekeeper serve-install.\n[Service]\n")
	for _, k := range []string{"StateDirectory", "StateDirectoryMode"} {
		fmt.Fprintf(&sb, "%s=%s\n", k, unitSetting(examples.ServeUnit, k))
	}
	return markedFile(sb.String())
}
