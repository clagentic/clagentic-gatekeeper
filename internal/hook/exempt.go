package hook

import (
	"fmt"
	"strings"
)

// ExemptCommandFlag is the pre-tool-use-bash flag, and the hooks-install flag,
// that name one exempt command glob. It may be given more than once.
const ExemptCommandFlag = "--exempt-command"

// DecisionExemptCommand is the decision recorded for a call left unrewritten
// because its command matched an exempt glob.
const DecisionExemptCommand = "exempt-command"

// ValidateExemptGlob refuses an entry that is not a command-prefix glob: literal
// words separated by single spaces, then optionally one trailing " *". The same
// form a runtime's sandbox exclusion list takes for a command prefix; without the
// "*" the entry is an exact command. Anything else is refused, never guessed at,
// so an entry cannot match more than it reads as.
func ValidateExemptGlob(entry string) error {
	refuse := func(why string) error {
		return fmt.Errorf("exempt command %q: %s", entry, why)
	}
	if entry == "" {
		return refuse("empty")
	}
	for i := 0; i < len(entry); i++ {
		if c := entry[i]; c < 0x20 || c == 0x7f {
			return refuse("contains a control character")
		}
	}
	// The whole entry is checked against one grammar: words separated by exactly
	// one space, the last token optionally a lone "*". Splitting on the single
	// space makes every stray space (leading, trailing, doubled, before the "*")
	// an empty word.
	words := strings.Split(entry, " ")
	if len(words) > 1 && words[len(words)-1] == "*" {
		words = words[:len(words)-1]
	}
	for _, w := range words {
		if w == "" {
			return refuse("not literal words separated by single spaces")
		}
		if strings.ContainsAny(w, `*?[]{}\`) {
			return refuse(`only a single trailing " *" is allowed as a glob`)
		}
	}
	return nil
}

// ExemptGlobs is a repeatable flag value that validates each entry as it is set.
type ExemptGlobs struct {
	List []string
	// Err is the first entry Set refused; the flag package wraps it, so a caller
	// that must tell a refused entry from another flag error reads it here.
	Err error
}

func (g *ExemptGlobs) String() string {
	if g == nil {
		return ""
	}
	return strings.Join(g.List, " ")
}

// Set adds one entry, or refuses it.
func (g *ExemptGlobs) Set(entry string) error {
	if err := ValidateExemptGlob(entry); err != nil {
		if g.Err == nil {
			g.Err = err
		}
		return err
	}
	g.List = append(g.List, entry)
	return nil
}

// exemptMatch reports whether command is exactly one simple command that an
// entry of globs matches. Any doubt is false, so the call keeps the delivery:
// a compound or a command the grammar cannot parse is never exempt, because a
// runtime keeps a compound sandboxed whatever its first word is.
func exemptMatch(globs []string, command string) bool {
	if len(globs) == 0 {
		return false
	}
	segments, ok := splitSimpleCommands(command)
	if !ok || len(segments) != 1 {
		return false
	}
	// The grammar tolerates the discard redirections for the read-only class; an
	// exempt command carries no redirection at all.
	for _, r := range discardRedirects {
		if strings.Contains(command, r) {
			return false
		}
	}
	for _, g := range globs {
		prefix, isPrefix := strings.CutSuffix(g, " *")
		if command == prefix || (isPrefix && strings.HasPrefix(command, prefix+" ")) {
			return true
		}
	}
	return false
}
