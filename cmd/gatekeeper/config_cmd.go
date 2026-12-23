package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/clagentic/clagentic-gatekeeper/internal/config"
	"github.com/clagentic/clagentic-gatekeeper/internal/mint"
)

// configReadBack loads the file once it is written. It is a variable so a test
// can make the read-back disagree with what was written.
var configReadBack = config.Load

const (
	configUnset      = "(unset)"
	configBackupTime = "20060102T150405Z"
	// supportedConfigKeys is the allowlist, as the refusal and usage name it.
	supportedConfigKeys = "attestation.configured.{type,source,agent_id_source,session_id_source}, roles.<role>.entitled_identities, roles.<role>.min_grade, mint_record_path"
)

// mintRecordKey is the top-level key that turns the mint record on.
const mintRecordKey = "mint_record_path"

// usageError is a command-line mistake, as distinct from a refusal of a value or
// of the file. It exits 2 where a refusal exits 1.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func configUsage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  gatekeeper config set --config <path> [--check] [--if-unset] KEY=VALUE...")
	fmt.Fprintln(w, "  gatekeeper config get --config <path> [--json] [KEY...]")
	fmt.Fprintln(w, "  gatekeeper config migrate --config <path> [--check]")
	fmt.Fprintln(w, "keys: "+supportedConfigKeys)
}

// runConfig is the `config` command: set, get and migrate over the mint config
// file. It returns the process exit status: 0, 1 for a refusal, 2 for a usage
// error.
func runConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		configUsage(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "set":
		err = runConfigSet(args[1:], stdout, stderr)
	case "get":
		err = runConfigGet(args[1:], stdout, stderr)
	case "migrate":
		err = runConfigMigrate(args[1:], stdout, stderr)
	default:
		err = usageError{fmt.Sprintf("config: unknown subcommand %q", args[0])}
	}
	var ue usageError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		if ue.msg != "" {
			fmt.Fprintln(stderr, ue.msg)
		}
		configUsage(stderr)
		return 2
	default:
		fmt.Fprintln(stderr, err)
		return 1
	}
}

func configFlags(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet("config "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs, fs.String("config", "", "path to the config file (required)")
}

func parseConfigFlags(fs *flag.FlagSet, args []string, path *string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{}
	}
	if *path == "" {
		return usageError{"config: --config is required"}
	}
	return nil
}

// configKey is one allowlisted key and where it lives in the document.
type configKey struct {
	name string
	role string
	path []string
	list bool
}

func parseConfigKey(name string) (configKey, error) {
	if name == mintRecordKey {
		return configKey{name: name, path: []string{mintRecordKey}}, nil
	}
	if field, ok := strings.CutPrefix(name, "attestation.configured."); ok {
		switch field {
		case "type", "source", "agent_id_source", "session_id_source":
			return configKey{name: name, path: []string{"attestation", "configured", field}}, nil
		}
	}
	if rest, ok := strings.CutPrefix(name, "roles."); ok {
		if i := strings.LastIndex(rest, "."); i > 0 {
			role, field := rest[:i], rest[i+1:]
			if field == "entitled_identities" || field == "min_grade" {
				return configKey{name: name, role: role, path: []string{"roles", role, field}, list: field == "entitled_identities"}, nil
			}
		}
	}
	return configKey{}, fmt.Errorf("config: key %q is not supported; supported keys: %s", name, supportedConfigKeys)
}

// cfgValue is the value of one key: unset, a scalar or a list.
type cfgValue struct {
	set    bool
	scalar string
	list   []string
}

func (v cfgValue) String() string {
	switch {
	case !v.set:
		return configUnset
	case v.list != nil:
		return "[" + strings.Join(v.list, ", ") + "]"
	default:
		return v.scalar
	}
}

func (v cfgValue) equal(o cfgValue) bool {
	if v.set != o.set || v.scalar != o.scalar || len(v.list) != len(o.list) {
		return false
	}
	for i := range v.list {
		if v.list[i] != o.list[i] {
			return false
		}
	}
	return true
}

// parseConfigValue checks raw against the key's value grammar. An empty scalar
// is the request to remove the key.
func parseConfigValue(k configKey, raw string) (cfgValue, error) {
	if raw != strings.TrimSpace(raw) {
		return cfgValue{}, fmt.Errorf("config: %s: the value has leading or trailing whitespace", k.name)
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return cfgValue{}, fmt.Errorf("config: %s: the value has a control character", k.name)
		}
	}
	if k.list {
		return parseConfigList(k, raw)
	}
	if raw == "" {
		return cfgValue{}, nil
	}
	switch {
	case strings.HasSuffix(k.name, ".type") && raw != "env" && raw != "file":
		return cfgValue{}, fmt.Errorf("config: %s: %q is not a type; use env or file", k.name, raw)
	case strings.HasSuffix(k.name, ".min_grade") && !mint.ValidMinGrade(raw):
		return cfgValue{}, fmt.Errorf("config: %s: %q is not a grade; use workload or harness", k.name, raw)
	}
	return cfgValue{set: true, scalar: raw}, nil
}

func parseConfigList(k configKey, raw string) (cfgValue, error) {
	if !strings.HasPrefix(raw, "[") || !strings.HasSuffix(raw, "]") {
		return cfgValue{}, fmt.Errorf("config: %s: the value must be a list written as a YAML flow sequence, such as [a, b]", k.name)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.SequenceNode {
		return cfgValue{}, fmt.Errorf("config: %s: the value is not a YAML flow sequence", k.name)
	}
	items := []string{}
	seen := map[string]bool{}
	for _, n := range doc.Content[0].Content {
		if n.Kind != yaml.ScalarNode || n.Tag == "!!null" || n.Value == "" {
			return cfgValue{}, fmt.Errorf("config: %s: every list entry must be a non-empty string", k.name)
		}
		if seen[n.Value] {
			return cfgValue{}, fmt.Errorf("config: %s: %q is listed twice", k.name, n.Value)
		}
		seen[n.Value] = true
		items = append(items, n.Value)
	}
	return cfgValue{set: true, list: items}, nil
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

func isNullNode(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!null" }

// lookupNode follows path through mappings and returns the node there, or nil.
func lookupNode(doc *yaml.Node, path []string) *yaml.Node {
	cur := doc
	if cur.Kind == yaml.DocumentNode && len(cur.Content) == 1 {
		cur = cur.Content[0]
	}
	for _, seg := range path {
		cur = resolveAlias(cur)
		i := mapIndex(cur, seg)
		if i < 0 {
			return nil
		}
		cur = cur.Content[i+1]
	}
	return resolveAlias(cur)
}

func requireRole(doc *yaml.Node, k configKey) error {
	if k.role == "" {
		return nil
	}
	if n := lookupNode(doc, k.path[:2]); n == nil || n.Kind != yaml.MappingNode {
		return fmt.Errorf("config: %s: role %q is not in the file; creating a role is not supported", k.name, k.role)
	}
	return nil
}

// readNodeValue is the value the document holds for k.
func readNodeValue(doc *yaml.Node, k configKey) (cfgValue, error) {
	n := lookupNode(doc, k.path)
	if n == nil || isNullNode(n) {
		return cfgValue{}, nil
	}
	if k.list {
		if n.Kind != yaml.SequenceNode {
			return cfgValue{}, fmt.Errorf("config: %s: the file holds a value that is not a list", k.name)
		}
		items := []string{}
		for _, c := range n.Content {
			c = resolveAlias(c)
			if c.Kind != yaml.ScalarNode {
				return cfgValue{}, fmt.Errorf("config: %s: the file holds a list entry that is not a string", k.name)
			}
			items = append(items, c.Value)
		}
		return cfgValue{set: true, list: items}, nil
	}
	if n.Kind != yaml.ScalarNode {
		return cfgValue{}, fmt.Errorf("config: %s: the file holds a value that is not a scalar", k.name)
	}
	if n.Value == "" {
		return cfgValue{}, nil
	}
	return cfgValue{set: true, scalar: n.Value}, nil
}

// configValueOf is the value a loaded config carries for k.
func configValueOf(cfg *config.Config, k configKey) cfgValue {
	if k.role != "" {
		rc := cfg.Roles[k.role]
		if k.list {
			if len(rc.EntitledIdentities) == 0 {
				return cfgValue{set: rc.EntitledIdentities != nil, list: []string{}}
			}
			return cfgValue{set: true, list: rc.EntitledIdentities}
		}
		return scalarValue(rc.MinGrade)
	}
	if k.name == mintRecordKey {
		return scalarValue(cfg.MintRecordPath)
	}
	c := cfg.Attestation.Configured
	switch k.path[2] {
	case "type":
		return scalarValue(c.Type)
	case "source":
		return scalarValue(c.Source)
	case "agent_id_source":
		return scalarValue(c.AgentIDSource)
	default:
		return scalarValue(c.SessionIDSource)
	}
}

func scalarValue(s string) cfgValue { return cfgValue{set: s != "", scalar: s} }

// ensureMapping returns the mapping at path under the document root, creating
// each missing level.
func ensureMapping(doc *yaml.Node, path []string) (*yaml.Node, error) {
	if doc.Kind == 0 {
		doc.Kind = yaml.DocumentNode
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	cur := doc
	if cur.Kind == yaml.DocumentNode && len(cur.Content) == 1 {
		cur = cur.Content[0]
	}
	if isNullNode(cur) {
		*cur = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", HeadComment: cur.HeadComment, FootComment: cur.FootComment}
	}
	if cur.Kind != yaml.MappingNode {
		return nil, errors.New("the document root is not a mapping")
	}
	for _, seg := range path {
		i := mapIndex(cur, seg)
		if i < 0 {
			child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			cur.Content = append(cur.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: seg}, child)
			cur = child
			continue
		}
		child := cur.Content[i+1]
		if child.Kind == yaml.AliasNode {
			return nil, fmt.Errorf("%s is an alias, which this command does not edit", seg)
		}
		if isNullNode(child) {
			*child = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", HeadComment: child.HeadComment, LineComment: child.LineComment, FootComment: child.FootComment}
		}
		if child.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%s is not a mapping", seg)
		}
		cur = child
	}
	return cur, nil
}

// editNode sets k to v in the document, or removes it when v is unset. Comments
// on the key and on the value are kept.
func editNode(doc *yaml.Node, k configKey, v cfgValue) error {
	parentPath, leaf := k.path[:len(k.path)-1], k.path[len(k.path)-1]
	if !v.set {
		parent := lookupNode(doc, parentPath)
		if i := mapIndex(parent, leaf); i >= 0 {
			parent.Content = append(parent.Content[:i], parent.Content[i+2:]...)
		}
		return nil
	}
	parent, err := ensureMapping(doc, parentPath)
	if err != nil {
		return fmt.Errorf("config: %s: %w", k.name, err)
	}
	var n *yaml.Node
	if i := mapIndex(parent, leaf); i >= 0 {
		n = parent.Content[i+1]
		if n.Kind == yaml.AliasNode {
			return fmt.Errorf("config: %s: the value is an alias, which this command does not edit", k.name)
		}
	} else {
		n = &yaml.Node{}
		parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: leaf}, n)
	}
	next := yaml.Node{
		Kind: yaml.ScalarNode, Tag: "!!str", Value: v.scalar,
		HeadComment: n.HeadComment, LineComment: n.LineComment, FootComment: n.FootComment, Anchor: n.Anchor,
	}
	if k.list {
		next.Kind, next.Tag, next.Value, next.Style = yaml.SequenceNode, "!!seq", "", yaml.FlowStyle
		for _, item := range v.list {
			next.Content = append(next.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item})
		}
	}
	*n = next
	return nil
}

// configAssign is one KEY=VALUE of a set, with the value the file holds now.
type configAssign struct {
	key      configKey
	old, new cfgValue
}

func (a configAssign) changed() bool { return !a.old.equal(a.new) }

func (a configAssign) line(check bool) string {
	prefix := ""
	if check {
		prefix = "check: "
	}
	if !a.changed() {
		return fmt.Sprintf("%s%s: unchanged (%s)", prefix, a.key.name, a.new)
	}
	return fmt.Sprintf("%s%s: %s -> %s", prefix, a.key.name, a.old, a.new)
}

// readConfigFile reads the file's bytes and own stat without parsing them. A
// writer (forWrite) refuses a symlink, since a rename would replace the link and
// not the file it points to.
func readConfigFile(path string, forWrite bool) ([]byte, os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("config file not found: %s", path)
		}
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if forWrite {
			return nil, nil, fmt.Errorf("config: %s is a symlink; pass the file it points to", path)
		}
		if fi, err = os.Stat(path); err != nil {
			return nil, nil, fmt.Errorf("config: %w", err)
		}
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("config: %s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	return data, fi, nil
}

// openConfig reads the file and parses it the way every command does. It returns
// the bytes, the parsed document and the file's own stat.
func openConfig(path string, forWrite bool) ([]byte, *yaml.Node, os.FileInfo, error) {
	orig, fi, err := readConfigFile(path, forWrite)
	if err != nil {
		return nil, nil, nil, err
	}
	if _, err := config.LoadBytes(path, orig); err != nil {
		return nil, nil, nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(orig, &doc); err != nil {
		return nil, nil, nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	return orig, &doc, fi, nil
}

func runConfigSet(args []string, stdout, stderr io.Writer) error {
	fs, cfgPath := configFlags("set", stderr)
	check := fs.Bool("check", false, "print what would change and write nothing")
	ifUnset := fs.Bool("if-unset", false, "keep the value a key already has; set only the keys the file leaves unset")
	if err := parseConfigFlags(fs, args, cfgPath); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return usageError{"config set: at least one KEY=VALUE is required"}
	}
	type request struct {
		key configKey
		raw string
	}
	var reqs []request
	seen := map[string]bool{}
	for _, arg := range fs.Args() {
		name, raw, ok := strings.Cut(arg, "=")
		if !ok {
			return usageError{fmt.Sprintf("config set: %q is not KEY=VALUE", arg)}
		}
		k, err := parseConfigKey(name)
		if err != nil {
			return err
		}
		if seen[name] {
			return fmt.Errorf("config: %s is given twice", name)
		}
		seen[name] = true
		reqs = append(reqs, request{k, raw})
	}

	orig, doc, fi, err := openConfig(*cfgPath, true)
	if err != nil {
		return err
	}
	assigns := make([]configAssign, 0, len(reqs))
	for _, r := range reqs {
		if err := requireRole(doc, r.key); err != nil {
			return err
		}
		want, err := parseConfigValue(r.key, r.raw)
		if err != nil {
			return err
		}
		old, err := readNodeValue(doc, r.key)
		if err != nil {
			return err
		}
		if *ifUnset && old.set {
			want = old
		}
		assigns = append(assigns, configAssign{key: r.key, old: old, new: want})
	}

	pending := false
	for _, a := range assigns {
		if !a.changed() {
			continue
		}
		pending = true
		if err := editNode(doc, a.key, a.new); err != nil {
			return err
		}
	}
	var out []byte
	if pending {
		if out, err = encodeConfig(doc); err != nil {
			return fmt.Errorf("config: encode: %w", err)
		}
		if err := checkEdited(*cfgPath, out, assigns); err != nil {
			return err
		}
	}
	if !pending || *check {
		printAssigns(stdout, assigns, *check)
		return nil
	}

	if _, err := replaceVerified(*cfgPath, orig, out, fi, assigns); err != nil {
		return err
	}
	printAssigns(stdout, assigns, false)
	return nil
}

// replaceVerified backs the file up, replaces it atomically and reads it back,
// restoring the prior bytes when the read-back refuses or disagrees. It returns
// the backup's path.
func replaceVerified(path string, orig, out []byte, fi os.FileInfo, assigns []configAssign) (string, error) {
	backup, err := writeConfigFile(path, orig, out, fi)
	if err != nil {
		return "", err
	}
	if err := verifyWritten(path, assigns); err != nil {
		if rerr := atomicReplace(path, orig, fi); rerr != nil {
			return "", errors.Join(err, fmt.Errorf("config: restoring the prior file failed; it is saved at %s: %w", backup, rerr))
		}
		return "", fmt.Errorf("%w; the prior file is restored (backup %s)", err, backup)
	}
	return backup, nil
}

// runConfigMigrate applies the release migrations that need no serve unit to a
// config file. It reads the file without loading it, since the file it exists
// for is one the loader refuses. Nothing is written unless the result loads.
func runConfigMigrate(args []string, stdout, stderr io.Writer) error {
	fs, cfgPath := configFlags("migrate", stderr)
	check := fs.Bool("check", false, "print what would change and write nothing")
	if err := parseConfigFlags(fs, args, cfgPath); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"config migrate: takes no arguments"}
	}
	orig, fi, err := readConfigFile(*cfgPath, true)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(orig, &doc); err != nil {
		return fmt.Errorf("config: parse %s: %w", *cfgPath, err)
	}

	prefix := ""
	if *check {
		prefix = "check: "
	}
	var report []string
	changed := false
	for _, m := range configMigrations {
		if m.needsUnit {
			continue
		}
		did, reason := m.apply(&doc, migrationFacts{})
		verb := "not applied"
		if did {
			verb, changed = "applied", true
		}
		report = append(report, fmt.Sprintf("%smigration %s: %s: %s", prefix, m.name, verb, reason))
	}
	out := orig
	if changed {
		if out, err = encodeConfig(&doc); err != nil {
			return fmt.Errorf("config: encode: %w", err)
		}
	}
	cfg, err := config.LoadBytes(*cfgPath, out)
	if err == nil {
		err = checkLoaded(cfg, nil)
	}
	if err != nil {
		return fmt.Errorf("config migrate: the result does not load, nothing written: %w", err)
	}

	var outcome string
	switch {
	case !changed:
		outcome = fmt.Sprintf("%sconfig %s: up to date; nothing written", prefix, *cfgPath)
	case *check:
		outcome = fmt.Sprintf("%sconfig %s: would be rewritten; nothing written", prefix, *cfgPath)
	default:
		backup, err := replaceVerified(*cfgPath, orig, out, fi, nil)
		if err != nil {
			return err
		}
		outcome = fmt.Sprintf("config %s: rewritten; backup: %s", *cfgPath, backup)
	}
	for _, line := range append(report, outcome) {
		fmt.Fprintln(stdout, line)
	}
	return nil
}

func printAssigns(w io.Writer, assigns []configAssign, check bool) {
	for _, a := range assigns {
		fmt.Fprintln(w, a.line(check))
	}
}

// checkEdited is the strict parse of the edited bytes: the loader every command
// uses, the min_grade rule mint applies, and a comparison of each requested key
// with what that loader reads.
func checkEdited(name string, data []byte, assigns []configAssign) error {
	cfg, err := config.LoadBytes(name, data)
	if err != nil {
		return fmt.Errorf("config: the edited file does not load, nothing written: %w", err)
	}
	return checkLoaded(cfg, assigns)
}

func checkLoaded(cfg *config.Config, assigns []configAssign) error {
	for role, rc := range cfg.Roles {
		if !mint.ValidMinGrade(rc.MinGrade) {
			return fmt.Errorf("config: roles.%s.min_grade: %q is not a grade; use workload or harness", role, rc.MinGrade)
		}
	}
	for _, a := range assigns {
		got := configValueOf(cfg, a.key)
		// The decoder may give nil for an empty list; both mean no entries.
		emptyList := a.key.list && a.new.set && len(a.new.list) == 0 && len(got.list) == 0
		if !emptyList && !a.new.equal(got) {
			return fmt.Errorf("config: %s: the config reads %s, not the requested %s", a.key.name, got, a.new)
		}
	}
	return nil
}

func verifyWritten(path string, assigns []configAssign) error {
	cfg, err := configReadBack(path)
	if err != nil {
		return fmt.Errorf("config: read-back of the written file failed: %w", err)
	}
	if err := checkLoaded(cfg, assigns); err != nil {
		return fmt.Errorf("read-back mismatch: %w", err)
	}
	return nil
}

// writeConfigFile saves a backup of the prior bytes beside the file, then
// replaces the file atomically. It returns the backup's path.
func writeConfigFile(path string, orig, out []byte, fi os.FileInfo) (string, error) {
	backup, err := writeBackup(path, orig, fi)
	if err != nil {
		return "", err
	}
	if err := atomicReplace(path, out, fi); err != nil {
		return "", fmt.Errorf("config: write %s: %w (backup %s)", path, err, backup)
	}
	return backup, nil
}

func writeBackup(path string, data []byte, fi os.FileInfo) (string, error) {
	stamp := time.Now().UTC().Format(configBackupTime)
	for n := 0; n < 100; n++ {
		name := path + ".bak-" + stamp
		if n > 0 {
			name = fmt.Sprintf("%s-%d", name, n)
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("config: backup: %w", err)
		}
		err = writeSynced(f, data, fi.Mode().Perm(), fi)
		if err != nil {
			os.Remove(name)
			return "", fmt.Errorf("config: backup: %w", err)
		}
		return name, nil
	}
	return "", errors.New("config: backup: no free backup name")
}

// writeSynced writes data, gives f the owner of replaced when it is not nil and
// then mode, and fsyncs and closes f. Callers create f with mode 0600, and the
// owner goes first so that no group or other bit is set while the file still has
// the wrong group. Both go through the descriptor, so they reach the file that
// was opened whatever its name points at by then.
func writeSynced(f *os.File, data []byte, mode os.FileMode, replaced os.FileInfo) error {
	_, err := f.Write(data)
	if err == nil && replaced != nil {
		err = keepOwner(f, replaced)
	}
	if err == nil {
		err = setMode(f, mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// atomicReplace writes data to a temp file in path's directory, fsyncs it and
// renames it over path, with the mode and owner of the file it replaces.
func atomicReplace(path string, data []byte, fi os.FileInfo) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	if err = writeSynced(tmp, data, fi.Mode().Perm(), fi); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func runConfigGet(args []string, stdout, stderr io.Writer) error {
	fs, cfgPath := configFlags("get", stderr)
	asJSON := fs.Bool("json", false, "print the keys as one JSON object")
	if err := parseConfigFlags(fs, args, cfgPath); err != nil {
		return err
	}
	_, doc, _, err := openConfig(*cfgPath, false)
	if err != nil {
		return err
	}
	var keys []configKey
	if fs.NArg() == 0 {
		keys = allConfigKeys(doc)
	}
	for _, name := range fs.Args() {
		k, err := parseConfigKey(name)
		if err != nil {
			return err
		}
		if err := requireRole(doc, k); err != nil {
			return err
		}
		keys = append(keys, k)
	}
	values := make([]cfgValue, len(keys))
	for i, k := range keys {
		if values[i], err = readNodeValue(doc, k); err != nil {
			return err
		}
	}
	switch {
	case *asJSON:
		obj := make(map[string]any, len(keys))
		for i, k := range keys {
			switch v := values[i]; {
			case !v.set:
				obj[k.name] = nil
			case k.list:
				obj[k.name] = v.list
			default:
				obj[k.name] = v.scalar
			}
		}
		return json.NewEncoder(stdout).Encode(obj)
	case len(keys) == 1 && fs.NArg() == 1:
		fmt.Fprintln(stdout, values[0])
	default:
		for i, k := range keys {
			fmt.Fprintf(stdout, "%s: %s\n", k.name, values[i])
		}
	}
	return nil
}

// allConfigKeys is every readable key: the attestation.configured keys, then
// both role keys for each role in the file, in role-name order, then
// mint_record_path when the file sets it.
func allConfigKeys(doc *yaml.Node) []configKey {
	var keys []configKey
	for _, f := range []string{"type", "source", "agent_id_source", "session_id_source"} {
		k, _ := parseConfigKey("attestation.configured." + f)
		keys = append(keys, k)
	}
	var roleNames []string
	if m := lookupNode(doc, []string{"roles"}); m != nil && m.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(m.Content); i += 2 {
			roleNames = append(roleNames, m.Content[i].Value)
		}
	}
	sort.Strings(roleNames)
	for _, r := range roleNames {
		for _, f := range []string{"entitled_identities", "min_grade"} {
			keys = append(keys, configKey{name: "roles." + r + "." + f, role: r, path: []string{"roles", r, f}, list: f == "entitled_identities"})
		}
	}
	if k, _ := parseConfigKey(mintRecordKey); lookupNode(doc, k.path) != nil {
		keys = append(keys, k)
	}
	return keys
}
