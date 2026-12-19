package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// configEnvVar names the config file when --config is absent.
	configEnvVar = "CLAGENTIC_GATEKEEPER_CONFIG"
	// legacyConfigPath is the relative default every config-reading command used
	// before the standard chain; it stays as a fallback so no working caller
	// changes file.
	legacyConfigPath = "config.yaml"
	// configFlagUsage is the --config help text of every command that resolves
	// its default through resolveConfigPath.
	configFlagUsage = "path to the config file (default: " + configEnvVar + ", then ./config.yaml (deprecated), then the user config file, then the system config file)"
	// configRelPath is the config location under a config root, for both the user
	// root and the system root.
	configRelPath = "clagentic/gatekeeper/config.yaml"
)

// systemConfigPath is the system-wide config file. It is a variable so a test
// can point it at a temp file and never read the host's /etc.
var systemConfigPath = "/etc/" + configRelPath

// userConfigPath returns the per-user config file, or "" when the user config
// directory cannot be determined (no HOME and no XDG_CONFIG_HOME).
func userConfigPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, filepath.FromSlash(configRelPath))
}

func isFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// resolveConfigPath is the one default for every command whose --config default
// was the relative config.yaml. flagValue is what --config held: a non-empty
// value always wins and prints nothing. Otherwise, in order:
//
//  1. CLAGENTIC_GATEKEEPER_CONFIG, which must exist when set;
//  2. ./config.yaml, used as before, with one deprecation line on warn;
//  3. the user config file;
//  4. the system config file;
//  5. an error naming every path tried.
//
// ./config.yaml comes before the standard files so a caller that works today
// keeps reading the same file; the deprecation line names the standard file
// that would have won, which shows which callers still rely on the relative one.
func resolveConfigPath(flagValue string, warn io.Writer) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	user, system := userConfigPath(), systemConfigPath

	if env := os.Getenv(configEnvVar); env != "" {
		if !isFile(env) {
			return "", fmt.Errorf("%s is set to %s, which is not a readable file", configEnvVar, env)
		}
		return env, nil
	}

	var standard []string
	for _, p := range []string{user, system} {
		if p != "" {
			standard = append(standard, p)
		}
	}

	if isFile(legacyConfigPath) {
		line := "gatekeeper: deprecated: using ./config.yaml from the working directory; set --config or " +
			configEnvVar + ", or move it to " + strings.Join(standard, " or ")
		for _, p := range standard {
			if isFile(p) {
				line += "; " + p + " exists and would have been used"
				break
			}
		}
		fmt.Fprintln(warn, line)
		return legacyConfigPath, nil
	}

	for _, p := range standard {
		if isFile(p) {
			return p, nil
		}
	}

	tried := []string{configEnvVar + " (unset)", "./" + legacyConfigPath}
	if user == "" {
		tried = append(tried, "the user config file (no home or config directory)")
	}
	tried = append(tried, standard...)
	return "", errors.New("no config file found; pass --config or set " + configEnvVar + "; tried " + strings.Join(tried, ", "))
}
