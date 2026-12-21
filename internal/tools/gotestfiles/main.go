// Command gotestfiles runs the Go tests of the packages that contain the given
// repo-relative file paths. It is repo tooling for the loadout test profile
// (test.files and test.impacted), not part of the shipped gatekeeper binary.
//
// `go test` given .go files compiles only those files as one ad hoc package,
// which is wrong for a multi-file package, so each path is mapped to its
// package directory first.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"
)

// goTestArgs are the fixed arguments of the test run; the timeout matches the
// full tier, whose per-package limit the default 10m would undercut.
var goTestArgs = []string{"test", "-timeout", "30m", "-json"}

// noPackageEvent is the one event written when no path selects a package.
const noPackageEvent = `{"Action":"start","Package":"(no go package selected)"}`

// enclosingPackageDir cuts dir at its first testdata element: the go tool
// ignores testdata directories, so a file under one belongs to the package
// that holds the testdata directory, and ./x/testdata is not a package pattern.
func enclosingPackageDir(dir string) string {
	elems := strings.Split(dir, "/")
	for i, e := range elems {
		if e == "testdata" {
			if i == 0 {
				return "."
			}
			return strings.Join(elems[:i], "/")
		}
	}
	return dir
}

// packagePatterns maps repo-relative paths to a sorted, deduplicated list of
// ./<dir> package patterns. Paths that are not .go files are skipped.
func packagePatterns(paths []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		if !strings.HasSuffix(p, ".go") {
			continue
		}
		dir := enclosingPackageDir(path.Dir(path.Clean(strings.ReplaceAll(p, "\\", "/"))))
		pattern := "./" + dir
		if dir == "." {
			pattern = "."
		}
		if !seen[pattern] {
			seen[pattern] = true
			out = append(out, pattern)
		}
	}
	sort.Strings(out)
	return out
}

func main() {
	pkgs := packagePatterns(os.Args[1:])
	if len(pkgs) == 0 {
		// No Go package selected: loadout rejects a stream with no event as an
		// unrunnable run, so write one package-level start event, which is not
		// a test case, and exit successfully.
		fmt.Println(noPackageEvent)
		return
	}
	cmd := exec.Command("go", append(append([]string{}, goTestArgs...), pkgs...)...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "gotestfiles:", err)
		os.Exit(1)
	}
}
