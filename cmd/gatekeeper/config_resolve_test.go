package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMintConfigResolution drives runMint, the real entry point, with no
// --config unless a row passes one. Every file holds an empty document, so mint
// stops with "config <path> has no roles section": the path in that error is
// the file the resolver chose.
func TestMintConfigResolution(t *testing.T) {
	cases := []struct {
		name string
		// Which files exist: the working directory, the env var target, the user
		// path and the system path.
		cwd, env, user, system bool
		envMissing             bool // the env var names a file that does not exist
		noHome                 bool // neither HOME nor XDG_CONFIG_HOME is set
		explicit               bool // pass --config <a file that exists>
		wantUsed               string
		wantDeprecation        bool
		wantWould              string // the standard file the deprecation line must name as the winner
		wantErr                []string
	}{
		{name: "explicit wins over everything, no deprecation", explicit: true, cwd: true, env: true, user: true, system: true, wantUsed: "explicit"},
		{name: "env var wins over cwd and user", env: true, cwd: true, user: true, wantUsed: "env"},
		{name: "cwd before user, one deprecation line naming the user file", cwd: true, user: true, wantUsed: "cwd", wantDeprecation: true, wantWould: "user"},
		{name: "cwd alone, deprecation without a winner", cwd: true, wantUsed: "cwd", wantDeprecation: true},
		{name: "cwd before system names the system file", cwd: true, system: true, wantUsed: "cwd", wantDeprecation: true, wantWould: "system"},
		{name: "user file, no deprecation", user: true, system: true, wantUsed: "user"},
		{name: "system file only", system: true, wantUsed: "system"},
		{name: "none present names every path tried", wantErr: []string{"CLAGENTIC_GATEKEEPER_CONFIG", "./config.yaml", "{user}", "{system}"}},
		{name: "env var naming a missing file is an error naming the variable", envMissing: true, cwd: true, user: true, wantErr: []string{"CLAGENTIC_GATEKEEPER_CONFIG is set to"}},
		{name: "no home directory still names the other paths", noHome: true, wantErr: []string{"no home or config directory", "./config.yaml", "{system}"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			work := filepath.Join(root, "work")
			xdg := filepath.Join(root, "xdg")
			paths := map[string]string{
				"cwd":      filepath.Join(work, "config.yaml"),
				"env":      filepath.Join(root, "envdir", "config.yaml"),
				"user":     filepath.Join(xdg, "clagentic", "gatekeeper", "config.yaml"),
				"system":   filepath.Join(root, "etc", "clagentic", "gatekeeper", "config.yaml"),
				"explicit": filepath.Join(root, "explicit", "config.yaml"),
			}
			for name, present := range map[string]bool{
				"cwd": tc.cwd, "env": tc.env, "user": tc.user, "system": tc.system, "explicit": tc.explicit,
			} {
				if !present {
					continue
				}
				if err := os.MkdirAll(filepath.Dir(paths[name]), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(paths[name], []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(work, 0o755); err != nil {
				t.Fatal(err)
			}

			old, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chdir(work); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chdir(old) })

			oldSystem := systemConfigPath
			systemConfigPath = paths["system"]
			t.Cleanup(func() { systemConfigPath = oldSystem })

			t.Setenv("HOME", root)
			t.Setenv("XDG_CONFIG_HOME", xdg)
			if tc.noHome {
				t.Setenv("HOME", "")
				t.Setenv("XDG_CONFIG_HOME", "")
			}
			t.Setenv(configEnvVar, "")
			switch {
			case tc.env:
				t.Setenv(configEnvVar, paths["env"])
			case tc.envMissing:
				t.Setenv(configEnvVar, filepath.Join(root, "missing.yaml"))
			}

			args := []string{"--role", "builder"}
			if tc.explicit {
				args = append(args, "--config", paths["explicit"])
			}
			var runErr error
			stderr := captureStderr(t, func() { runErr = runMint(args) })
			if runErr == nil {
				t.Fatal("runMint succeeded on an empty config; want a stop that names the file used")
			}
			got := runErr.Error()

			if len(tc.wantErr) > 0 {
				for _, w := range tc.wantErr {
					w = strings.NewReplacer("{user}", paths["user"], "{system}", paths["system"]).Replace(w)
					if !strings.Contains(got, w) {
						t.Errorf("error %q does not contain %q", got, w)
					}
				}
				return
			}

			want := paths[tc.wantUsed]
			if tc.wantUsed == "cwd" {
				want = "config.yaml"
			}
			if !strings.Contains(got, "config "+want+" has no roles section") {
				t.Errorf("error %q does not show %s file %q was used", got, tc.wantUsed, want)
			}

			lines := 0
			for _, l := range strings.Split(strings.TrimSpace(stderr), "\n") {
				if strings.Contains(l, "deprecated") {
					lines++
					if tc.wantWould != "" && !strings.Contains(l, paths[tc.wantWould]+" exists and would have been used") {
						t.Errorf("deprecation line %q does not name %s file %q as the winner", l, tc.wantWould, paths[tc.wantWould])
					}
					if tc.wantWould == "" && strings.Contains(l, "would have been used") {
						t.Errorf("deprecation line %q names a winner, but no standard file exists", l)
					}
				}
			}
			wantLines := 0
			if tc.wantDeprecation {
				wantLines = 1
			}
			if lines != wantLines {
				t.Errorf("stderr has %d deprecation lines, want %d: %q", lines, wantLines, stderr)
			}
		})
	}
}
