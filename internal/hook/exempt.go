package hook

import (
	"fmt"
	"regexp"
	"slices"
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
	return validateCommandGlob("exempt command", entry)
}

// validateCommandGlob is the one glob grammar of --exempt-command and
// --deliver-command; label names the flag's subject in the refusal.
func validateCommandGlob(label, entry string) error {
	refuse := func(why string) error {
		return fmt.Errorf("%s %q: %s", label, entry, why)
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

// DeliverCommandFlag is the pre-tool-use-bash flag, and the hooks-install flag,
// that name one deliver command glob, in the grammar of ValidateExemptGlob. It may
// be given more than once.
const DeliverCommandFlag = "--deliver-command"

// DecisionNotListed is the decision recorded for a call left unrewritten because a
// deliver list is registered and the call is not exactly one simple command that
// matches it.
const DecisionNotListed = "not-listed"

// ValidateDeliverGlob refuses an entry that is not a command-prefix glob, by the
// grammar of ValidateExemptGlob.
func ValidateDeliverGlob(entry string) error {
	return validateCommandGlob("deliver command", entry)
}

// DeliverGlobs is a repeatable flag value that validates each entry as it is set,
// as ExemptGlobs does, with the deliver command's own refusal text.
type DeliverGlobs struct{ ExemptGlobs }

// Set adds one entry, or refuses it.
func (g *DeliverGlobs) Set(entry string) error {
	if err := ValidateDeliverGlob(entry); err != nil {
		if g.Err == nil {
			g.Err = err
		}
		return err
	}
	g.List = append(g.List, entry)
	return nil
}

// ExemptCommandArgFlag is the pre-tool-use-bash flag, and the hooks-install flag,
// that pair one exempt glob with an argument template. Its value is the glob, one
// space, then the template: a template holds no space, so the last space of the
// value is the one boundary, whatever spaces the glob has. It may be given more
// than once, at most once per glob.
const ExemptCommandArgFlag = "--exempt-command-arg"

// DecisionExemptAppended is the decision recorded for an exempt call that got its
// glob's argument template appended.
const DecisionExemptAppended = "exempt-appended"

// DecisionWouldAppend is what warn mode records for the same call; nothing is
// appended.
const DecisionWouldAppend = "would-append"

// dirPlaceholder is the one token of a template that stands for the delivery
// directory.
const dirPlaceholder = "{dir}"

// ExemptTemplate pairs an exempt glob with the argument appended to a call that
// glob matches.
type ExemptTemplate struct {
	Glob     string
	Template string
}

// templateGrammar is the closed form of a template: one shell word, one
// placeholder, and no character a shell or a glob reads as syntax.
var templateGrammar = regexp.MustCompile(`^[A-Za-z0-9._=/-]*\{dir\}[A-Za-z0-9._=/-]*$`)

// ValidateExemptTemplate refuses a template that is not one shell word with
// exactly one "{dir}" placeholder and otherwise only [A-Za-z0-9._=/-].
func ValidateExemptTemplate(glob, template string) error {
	if !templateGrammar.MatchString(template) {
		return fmt.Errorf("exempt command argument for %q: template %q must be one word with exactly one %s and otherwise only [A-Za-z0-9._=/-]", glob, template, dirPlaceholder)
	}
	return nil
}

// ValidateExemptTemplates checks a registration's templates against its exempt
// globs: each template is well formed, its glob is one of the exempt globs, and no
// glob has two.
func ValidateExemptTemplates(globs []string, templates []ExemptTemplate) error {
	seen := map[string]bool{}
	for _, t := range templates {
		if err := ValidateExemptTemplate(t.Glob, t.Template); err != nil {
			return err
		}
		if !slices.Contains(globs, t.Glob) {
			return fmt.Errorf("exempt command argument for %q: the glob is not one of the --exempt-command entries", t.Glob)
		}
		if seen[t.Glob] {
			return fmt.Errorf("exempt command argument for %q: a second template for the same glob", t.Glob)
		}
		seen[t.Glob] = true
	}
	return nil
}

// ExemptTemplateArgs is a repeatable flag value that parses each "glob template"
// pair as it is set. Whether the glob is an exempt glob is checked once every flag
// is known, by ValidateExemptTemplates.
type ExemptTemplateArgs struct {
	List []ExemptTemplate
	// Err is the first entry Set refused, as ExemptGlobs.Err is.
	Err error
}

func (a *ExemptTemplateArgs) String() string {
	if a == nil {
		return ""
	}
	parts := make([]string, len(a.List))
	for i, t := range a.List {
		parts[i] = t.Glob + " " + t.Template
	}
	return strings.Join(parts, ", ")
}

// Set adds one pair, or refuses it.
func (a *ExemptTemplateArgs) Set(value string) error {
	err := func() error {
		i := strings.LastIndexByte(value, ' ')
		if i < 0 {
			return fmt.Errorf("exempt command argument %q: want '<glob> <template>'", value)
		}
		glob, template := value[:i], value[i+1:]
		if err := ValidateExemptGlob(glob); err != nil {
			return err
		}
		if err := ValidateExemptTemplate(glob, template); err != nil {
			return err
		}
		for _, t := range a.List {
			if t.Glob == glob {
				return fmt.Errorf("exempt command argument for %q: a second template for the same glob", glob)
			}
		}
		a.List = append(a.List, ExemptTemplate{Glob: glob, Template: template})
		return nil
	}()
	if err != nil && a.Err == nil {
		a.Err = err
	}
	return err
}

// exemptMatch reports whether command is exactly one simple command that an
// entry of globs matches, and the template of the first matching glob that has
// one ("" when none). Any doubt is false, so the call keeps the delivery:
// a compound or a command the grammar cannot parse is never exempt, because a
// runtime keeps a compound sandboxed whatever its first word is.
func exemptMatch(globs []string, templates []ExemptTemplate, command string) (bool, string) {
	if len(globs) == 0 || !singleSimpleCommand(command) {
		return false, ""
	}
	matched := false
	for _, g := range globs {
		if !globMatches(g, command) {
			continue
		}
		matched = true
		for _, t := range templates {
			if t.Glob == g {
				return true, t.Template
			}
		}
	}
	return matched, ""
}

// deliverMatch reports whether command is exactly one simple command that an
// entry of globs matches: the same shape exemptMatch reads, so a compound or a
// redirected call is never listed.
func deliverMatch(globs []string, command string) bool {
	if !singleSimpleCommand(command) {
		return false
	}
	for _, g := range globs {
		if globMatches(g, command) {
			return true
		}
	}
	return false
}

// singleSimpleCommand reports whether command parses as exactly one simple
// command with no redirection. Any doubt is false.
func singleSimpleCommand(command string) bool {
	segments, ok := splitSimpleCommands(command)
	if !ok || len(segments) != 1 {
		return false
	}
	// The grammar tolerates the discard redirections for the read-only class; an
	// exempt or listed command carries no redirection at all.
	for _, r := range discardRedirects {
		if strings.Contains(command, r) {
			return false
		}
	}
	return true
}

// globMatches reports whether command is the glob's exact command or, for a
// trailing " *", the glob's prefix followed by a space and anything.
func globMatches(glob, command string) bool {
	prefix, isPrefix := strings.CutSuffix(glob, " *")
	return command == prefix || (isPrefix && strings.HasPrefix(command, prefix+" "))
}

// templateApplied reports whether command already carries the argument the
// template would add, or a bare "--" after which an appended word would be an
// operand: the literal text before the placeholder, as a word of its own or (when
// it ends in "=") followed by anything, or that text without the "=" as a word.
func templateApplied(template, command string) bool {
	lead, _, _ := strings.Cut(template, dirPlaceholder)
	name := strings.TrimSuffix(lead, "=")
	for _, w := range strings.Fields(command) {
		w = strings.TrimLeft(w, `"'`)
		if w == "--" {
			return true
		}
		if lead == "" {
			continue
		}
		if w == lead || (name != lead && (w == name || strings.HasPrefix(w, lead))) {
			return true
		}
	}
	return false
}

// exemptAppend is the outcome of a call that matched an exempt glob. Without a
// template, or when the command already carries the argument, or when the call has
// no usable directory, it is left alone as the exempt setting always leaves it.
// Otherwise the template, rendered with the call's own directory, goes after the
// command: an argument keeps the call matching a runtime's sandbox exclusion that
// a prefix would defeat. Warn mode records that it would and appends nothing.
func (h *ClaudeCode) exemptAppend(p Payload, command, template string) (string, string, error) {
	if template == "" || templateApplied(template, command) {
		return "", DecisionExemptCommand, nil
	}
	rec, ok, _, err := h.callRecord(p)
	if err != nil || !ok || CheckDeliverable(rec.Dir) != nil {
		return "", DecisionExemptCommand, nil
	}
	if h.Mode != ModeEnforce {
		return "", DecisionWouldAppend, nil
	}
	return command + " " + strings.Replace(template, dirPlaceholder, rec.Dir, 1), DecisionExemptAppended, nil
}
