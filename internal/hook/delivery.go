package hook

import (
	"errors"
	"path/filepath"
	"regexp"
)

// EnvDir is the delivery variable of the identity contract's section 6.
const EnvDir = "CLAGENTIC_IDENTITY_DIR"

// deliverable admits the characters a spawn directory path has. The path is
// handed to a launcher that places it in a child's environment assignment, so
// anything outside this set (space, quote, dollar, brace, backtick, glob) is
// refused rather than escaped.
var deliverable = regexp.MustCompile(`^/[A-Za-z0-9._/+-]+$`)

// CheckDeliverable refuses a directory path that is not safe to hand to a
// launcher as an environment assignment.
func CheckDeliverable(dir string) error {
	if !deliverable.MatchString(dir) || filepath.Clean(dir) != dir {
		return errors.New("the delivery directory path is not a plain absolute path")
	}
	return nil
}
