package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// serveInstallBackupsDir is the directory beside the config file that holds one
	// subdirectory per run. It is never a directory systemd loads units from.
	serveInstallBackupsDir = "serve-install-backups"
	manifestName           = "manifest.json"
	backupStamp            = "20060102T150405Z"

	kindUnit   = "unit"
	kindDropIn = "dropin"
	kindConfig = "config"
)

// installHost is the boundary serve-install and serve-revert cross: the service
// manager, atomic file replacement and the clock. The real one is
// osInstallHost; tests inject a recording one.
type installHost interface {
	// Show returns the unit's systemctl show properties, with exec.ErrNotFound
	// when there is no systemctl.
	Show(unit string, props ...string) (map[string]string, error)
	// DaemonReload is the only service-manager call that changes anything.
	DaemonReload() error
	// WriteAtomic replaces path through a temporary file in the same directory.
	// A replaced file keeps its mode and owner; a new one gets mode.
	WriteAtomic(path string, data []byte, mode os.FileMode) error
	Now() time.Time
}

type installOpts struct {
	unit, unitDir, binary, config, user, group, backupDir string
	force, dryRun                                         bool
}

// installChange is one file a run writes.
type installChange struct {
	kind          string
	path          string
	existed       bool
	before, after string
	mode          os.FileMode
}

func (c installChange) isUnitFile() bool { return c.kind == kindUnit || c.kind == kindDropIn }

// installedUnit is what the service manager and the unit file say about the
// serve unit. path is "" when the unit is not installed.
type installedUnit struct {
	path, text              string
	user, group, workingDir string
	runtimeDirs, stateDirs  []string
}

var errServeInstallFailed = errors.New("serve-install failed")

func runServeInstall(args []string, stdout io.Writer) error {
	return runServeInstallWith(args, osInstallHost{systemctl: "systemctl"}, stdout)
}

func runServeRevert(args []string, stdout io.Writer) error {
	return runServeRevertWith(args, osInstallHost{systemctl: "systemctl"}, stdout)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func unitFromText(path, text string) installedUnit {
	return installedUnit{
		path: path, text: text,
		user: unitSetting(text, "User"), group: unitSetting(text, "Group"), workingDir: unitSetting(text, "WorkingDirectory"),
		runtimeDirs: strings.Fields(unitSetting(text, "RuntimeDirectory")), stateDirs: strings.Fields(unitSetting(text, "StateDirectory")),
	}
}

// readInstalledUnit asks the service manager for the effective unit. A unit it
// does not know is returned with an empty path; without systemctl the unit file
// under --unit-dir, when there is one, stands in.
func readInstalledUnit(host installHost, o installOpts, stdout io.Writer) (inst installedUnit, noSystemctl bool, err error) {
	show, err := host.Show(o.unit, "LoadState", "FragmentPath", "User", "Group", "RuntimeDirectory", "StateDirectory", "WorkingDirectory")
	switch {
	case errors.Is(err, exec.ErrNotFound):
		fmt.Fprintln(stdout, "systemctl: not found; unit step skipped")
		if o.unitDir != "" {
			p := filepath.Join(o.unitDir, o.unit)
			b, rerr := os.ReadFile(p)
			if rerr == nil {
				return unitFromText(p, string(b)), true, nil
			}
			if !errors.Is(rerr, fs.ErrNotExist) {
				return inst, true, rerr
			}
		}
		return inst, true, nil
	case err != nil:
		return inst, false, fmt.Errorf("read unit %s: %w", o.unit, err)
	}
	switch show["LoadState"] {
	case "", "not-found":
		return inst, false, nil
	case "loaded":
	default:
		return inst, false, fmt.Errorf("unit %s has load state %q; not touching it", o.unit, show["LoadState"])
	}
	if show["FragmentPath"] == "" {
		return inst, false, fmt.Errorf("unit %s is loaded without a unit file (transient); not touching it", o.unit)
	}
	b, err := os.ReadFile(show["FragmentPath"])
	if err != nil {
		return inst, false, unreadable(show["FragmentPath"], err)
	}
	inst = unitFromText(show["FragmentPath"], string(b))
	inst.user, inst.group, inst.workingDir = show["User"], show["Group"], show["WorkingDirectory"]
	inst.runtimeDirs, inst.stateDirs = strings.Fields(show["RuntimeDirectory"]), strings.Fields(show["StateDirectory"])
	return inst, false, nil
}

// refuseSymlink refuses path when it is itself a link, dangling or not: a rename
// over it would put a regular file in its place and leave the target as it was.
// Any other state of path is for the caller's own read or write to report.
func refuseSymlink(path string) error {
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		return nil
	}
	return fmt.Errorf("%s is a symlink; nothing was written. Put the file itself at that path in place of the link, then run again", path)
}

// unreadable is the error for a failed read of a file a run may replace: a link
// whose target is missing is refused as a link.
func unreadable(path string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		if lerr := refuseSymlink(path); lerr != nil {
			return lerr
		}
	}
	return err
}

// planUnit decides what happens to the base unit and its serve-install drop-in.
func planUnit(o installOpts, inst installedUnit, stdout io.Writer) ([]installChange, error) {
	if inst.path == "" {
		var missing []string
		for name, v := range map[string]string{"--unit-dir": o.unitDir, "--binary": o.binary, "--config": o.config, "--user": o.user, "--group": o.group} {
			if v == "" {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("unit %s is not installed; a fresh install needs --unit-dir, --binary, --config, --user and --group (missing %s)", o.unit, strings.Join(missing, ", "))
		}
		body, err := renderServeUnit(unitValues{o.user, o.group, o.binary, o.config})
		if err != nil {
			return nil, err
		}
		return []installChange{{kind: kindUnit, path: filepath.Join(o.unitDir, o.unit), after: markedFile(body), mode: 0o644}}, nil
	}

	if isManaged(inst.text) || o.force {
		carried := valuesFromUnit(inst.text)
		body, err := renderServeUnit(unitValues{
			user:   firstNonEmpty(o.user, inst.user, carried.user),
			group:  firstNonEmpty(o.group, inst.group, carried.group),
			binary: firstNonEmpty(o.binary, carried.binary),
			config: firstNonEmpty(o.config, carried.config),
		})
		if err != nil {
			return nil, err
		}
		want := markedFile(body)
		if want == inst.text {
			fmt.Fprintf(stdout, "%s %s: up to date\n", kindUnit, inst.path)
			return nil, nil
		}
		return []installChange{{kind: kindUnit, path: inst.path, existed: true, before: inst.text, after: want, mode: 0o644}}, nil
	}

	fmt.Fprintf(stdout, "%s %s: left as is: locally edited (no serve-install marker, or its hash differs from the body); --force replaces it with the template\n", kindUnit, inst.path)
	dropPath := filepath.Join(filepath.Dir(inst.path), o.unit+".d", serveInstallDropInName)
	want := renderServeDropIn()
	have, err := os.ReadFile(dropPath)
	switch {
	case err == nil && string(have) == want:
		fmt.Fprintf(stdout, "%s %s: up to date\n", kindDropIn, dropPath)
	case err == nil && !isManaged(string(have)):
		fmt.Fprintf(stdout, "%s %s: left as is: locally edited\n", kindDropIn, dropPath)
	case err == nil:
		return []installChange{{kind: kindDropIn, path: dropPath, existed: true, before: string(have), after: want, mode: 0o644}}, nil
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	case len(inst.stateDirs) > 0:
		fmt.Fprintf(stdout, "%s %s: not needed: the unit already has StateDirectory=%s\n", kindDropIn, dropPath, strings.Join(inst.stateDirs, " "))
	default:
		return []installChange{{kind: kindDropIn, path: dropPath, after: want, mode: 0o644}}, nil
	}
	return nil, nil
}

// configPathOf is the config the run migrates: --config, else the --config of
// the installed unit's ExecStart. "" says the config step is skipped, and why on
// stdout.
func configPathOf(o installOpts, inst installedUnit, stdout io.Writer) string {
	if o.config != "" || inst.path == "" {
		if o.config == "" {
			fmt.Fprintf(stdout, "%s: skipped: no config named (--config, or --config in the ExecStart of an installed unit)\n", kindConfig)
		}
		return o.config
	}
	derived := valuesFromUnit(inst.text).config
	if derived == "" {
		fmt.Fprintf(stdout, "%s: skipped: the installed unit's ExecStart names no config\n", kindConfig)
		return ""
	}
	if !filepath.IsAbs(derived) {
		wd := strings.TrimLeft(inst.workingDir, "-")
		if wd == "" {
			fmt.Fprintf(stdout, "%s: skipped: the unit's ExecStart names the relative config %s and the unit has no WorkingDirectory= to resolve it against\n", kindConfig, derived)
			return ""
		}
		derived = filepath.Join(wd, derived)
	}
	return derived
}

// planConfig runs the config migrations in order and returns the config change
// when one applied, after checking that the result loads the way serve loads it.
func planConfig(cfgPath string, inst installedUnit, unitChanges []installChange, stdout io.Writer) (*installChange, error) {
	if cfgPath == "" {
		return nil, nil
	}
	orig, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", cfgPath, unreadable(cfgPath, err))
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(orig, &doc); err != nil {
		return nil, fmt.Errorf("config %s: %w", cfgPath, err)
	}

	mf := migrationFacts{runtimeDirs: inst.runtimeDirs, hasStateDir: len(inst.stateDirs) > 0}
	for _, c := range unitChanges {
		if unitSetting(c.after, "StateDirectory") != "" {
			mf.hasStateDir = true
		}
		if c.kind == kindUnit {
			mf.runtimeDirs = strings.Fields(unitSetting(c.after, "RuntimeDirectory"))
		}
	}
	changed := false
	for _, m := range configMigrations {
		did, reason := m.apply(&doc, mf)
		verb := "not applied"
		if did {
			verb, changed = "applied", true
		}
		fmt.Fprintf(stdout, "migration %s: %s: %s\n", m.name, verb, reason)
	}
	if !changed {
		fmt.Fprintf(stdout, "%s %s: up to date\n", kindConfig, cfgPath)
		return nil, nil
	}
	out, err := encodeConfig(&doc)
	if err != nil {
		return nil, fmt.Errorf("config %s: encode: %w", cfgPath, err)
	}
	if err := loadsLikeServe(out); err != nil {
		return nil, fmt.Errorf("config %s: the migrated config does not load, nothing written: %w", cfgPath, err)
	}
	return &installChange{kind: kindConfig, path: cfgPath, existed: true, before: string(orig), after: string(out)}, nil
}

// loadsLikeServe loads data through the loader serve uses, from a scratch file.
func loadsLikeServe(data []byte) error {
	dir, err := os.MkdirTemp("", "serve-install-validate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		return err
	}
	_, err = loadConfig(p, io.Discard)
	return err
}

func runServeInstallWith(args []string, host installHost, stdout io.Writer) error {
	fs := flag.NewFlagSet("serve-install", flag.ContinueOnError)
	var o installOpts
	fs.StringVar(&o.unit, "unit", defaultServeUnit, "systemd unit that runs serve")
	fs.StringVar(&o.unitDir, "unit-dir", "", "directory for a unit that is not installed yet (an installed unit's directory comes from systemd)")
	fs.StringVar(&o.binary, "binary", "", "gatekeeper binary the unit runs (default: the installed unit's)")
	fs.StringVar(&o.config, "config", "", "config file to migrate (default: --config in the installed unit's ExecStart)")
	fs.StringVar(&o.user, "user", "", "User= of the unit (default: the installed unit's)")
	fs.StringVar(&o.group, "group", "", "Group= of the unit (default: the installed unit's)")
	fs.StringVar(&o.backupDir, "backup-dir", "", "directory for this run's backups (default: a timestamped directory under "+serveInstallBackupsDir+" beside the config file)")
	fs.BoolVar(&o.force, "force", false, "replace a locally edited unit with the template")
	fs.BoolVar(&o.dryRun, "dry-run", false, "print the diffs and migrations, write nothing")
	if err := fs.Parse(args); err != nil {
		return err
	}

	inst, noSystemctl, err := readInstalledUnit(host, o, stdout)
	if err != nil {
		return fmt.Errorf("serve-install: %w", err)
	}
	var changes []installChange
	if !noSystemctl {
		if changes, err = planUnit(o, inst, stdout); err != nil {
			return fmt.Errorf("serve-install: %w", err)
		}
	}
	cfgPath := configPathOf(o, inst, stdout)
	cfgChange, err := planConfig(cfgPath, inst, changes, stdout)
	if err != nil {
		return fmt.Errorf("serve-install: %w", err)
	}
	if cfgChange != nil {
		changes = append(changes, *cfgChange)
	}
	// Before any output of a diff or any write, so a refused run has nothing to
	// undo. Only paths this run would write are looked at.
	for _, c := range changes {
		if err := refuseSymlink(c.path); err != nil {
			return fmt.Errorf("serve-install: %w", err)
		}
	}

	for _, c := range changes {
		verb := map[bool]string{true: "replaced", false: "created"}[c.existed]
		if o.dryRun {
			verb = "would be " + verb
		}
		fmt.Fprintf(stdout, "%s %s: %s\n%s", c.kind, c.path, verb, unifiedDiff(c.path, c.existed, c.before, c.after))
	}
	if o.dryRun {
		fmt.Fprintln(stdout, "dry-run: nothing written, no backup made, no daemon-reload")
		return nil
	}
	if len(changes) == 0 {
		fmt.Fprintln(stdout, "serve-install: everything up to date; nothing written")
		return nil
	}

	backupDir := o.backupDir
	if backupDir == "" {
		if cfgPath == "" {
			return errors.New("serve-install: --backup-dir is required when no config file is named")
		}
		backupDir = filepath.Join(filepath.Dir(cfgPath),serveInstallBackupsDir, host.Now().UTC().Format(backupStamp))
	}
	manifest, err := applyInstall(host, changes, backupDir, host.Now())
	if err != nil {
		fmt.Fprintf(stdout, "serve-install: failed: %v\n", err)
		return errServeInstallFailed
	}
	exe := firstNonEmpty(o.binary, "gatekeeper")
	fmt.Fprintf(stdout, "backup: %s\nrevert: %s serve-revert --manifest %s\n", backupDir, exe, manifest)
	for _, c := range changes {
		if c.isUnitFile() {
			fmt.Fprintln(stdout, "daemon-reload: done; the unit is not restarted (serve-restart restarts it)")
			break
		}
	}
	return nil
}

// installManifest records one run so serve-revert can undo it.
type installManifest struct {
	Version     int             `json:"version"`
	CreatedAt   string          `json:"created_at"`
	Entries     []manifestEntry `json:"entries"`
	CreatedDirs []string        `json:"created_dirs,omitempty"`
}

type manifestEntry struct {
	Kind      string `json:"kind"`
	Path      string `json:"path"`
	Backup    string `json:"backup,omitempty"`
	Created   bool   `json:"created,omitempty"`
	Mode      uint32 `json:"mode,omitempty"`
	SHABefore string `json:"sha256_before,omitempty"`
	SHAAfter  string `json:"sha256_after"`
}

// applyInstall backs up every file the run replaces, records the run, writes the
// changes and daemon-reloads once when a unit file changed. A failed backup or
// manifest write removes the backup directory this run created; a failed write
// restores what the run already wrote from its own backup before it returns.
func applyInstall(host installHost, changes []installChange, backupDir string, now time.Time) (_ string, err error) {
	// The manifest outlives this process's working directory, so every path in
	// it is absolute and serve-revert works from anywhere.
	backupDir, err = filepath.Abs(backupDir)
	if err != nil {
		return "", err
	}
	changes = append([]installChange(nil), changes...)
	for i := range changes {
		if changes[i].path, err = filepath.Abs(changes[i].path); err != nil {
			return "", err
		}
	}
	for _, c := range changes {
		if !c.isUnitFile() {
			continue
		}
		// systemd loads the base unit's directory and, for a drop-in, the unit
		// directory that holds its .d directory.
		loaded := filepath.Dir(c.path)
		if c.kind == kindDropIn {
			loaded = filepath.Dir(loaded)
		}
		if rel, err := filepath.Rel(loaded, backupDir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("backup directory %s is inside %s, where systemd loads %s from", backupDir, loaded, c.path)
		}
	}
	if err := os.MkdirAll(filepath.Dir(backupDir), 0o700); err != nil {
		return "", err
	}
	if err := os.Mkdir(backupDir, 0o700); err != nil {
		return "", fmt.Errorf("backup directory: %w", err)
	}
	// Once the manifest is written the backups are the way back, and they stay.
	recorded := false
	defer func() {
		if recorded {
			return
		}
		if rerr := os.RemoveAll(backupDir); rerr != nil {
			err = errors.Join(err, fmt.Errorf("the incomplete backup directory %s is left behind: %w", backupDir, rerr))
		}
	}()
	m := installManifest{Version: 1, CreatedAt: now.UTC().Format(time.RFC3339)}
	for i, c := range changes {
		e := manifestEntry{Kind: c.kind, Path: c.path, Created: !c.existed, SHAAfter: sha256Hex([]byte(c.after))}
		if c.existed {
			st, err := os.Stat(c.path)
			if err != nil {
				return "", err
			}
			e.Mode = uint32(st.Mode().Perm())
			e.SHABefore = sha256Hex([]byte(c.before))
			e.Backup = filepath.Join(backupDir, fmt.Sprintf("%d-%s", i, filepath.Base(c.path)))
			f, err := os.OpenFile(e.Backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return "", err
			}
			if err := writeSynced(f, []byte(c.before), st.Mode().Perm(), nil); err != nil {
				return "", err
			}
		} else if _, err := os.Stat(filepath.Dir(c.path)); errors.Is(err, fs.ErrNotExist) {
			m.CreatedDirs = append(m.CreatedDirs, filepath.Dir(c.path))
		}
		m.Entries = append(m.Entries, e)
	}
	manifestPath := filepath.Join(backupDir, manifestName)
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(manifestPath, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	recorded = true

	reload := false
	for i, c := range changes {
		err := os.MkdirAll(filepath.Dir(c.path), 0o755)
		if err == nil {
			err = host.WriteAtomic(c.path, []byte(c.after), c.mode)
		}
		if err != nil {
			err = fmt.Errorf("write %s: %w", c.path, err)
			if _, rerr := restoreEntries(host, m, m.Entries[:i]); rerr != nil {
				err = errors.Join(err, fmt.Errorf("restore: %w", rerr))
			}
			for _, done := range changes[:i] {
				reload = reload || done.isUnitFile()
			}
			if reload {
				if rerr := host.DaemonReload(); rerr != nil {
					err = errors.Join(err, fmt.Errorf("daemon-reload: %w", rerr))
				}
			}
			return "", err
		}
		reload = reload || c.isUnitFile()
	}
	if reload {
		if err := host.DaemonReload(); err != nil {
			return "", fmt.Errorf("daemon-reload: %w", err)
		}
	}
	return manifestPath, nil
}

// restoreEntries undoes entries, last first: a replaced file gets its backed-up
// bytes back, a created file is removed, and a directory the run created is
// removed once empty. It goes on past a failure and returns every error joined;
// unitChanged reports that a unit file or drop-in was restored or removed, so the
// caller daemon-reloads even when a later restore failed.
func restoreEntries(host installHost, m installManifest, entries []manifestEntry) (unitChanged bool, err error) {
	var errs []error
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		var rerr error
		if e.Created {
			if rerr = os.Remove(e.Path); errors.Is(rerr, fs.ErrNotExist) {
				rerr = nil
			}
		} else {
			var data []byte
			if data, rerr = os.ReadFile(e.Backup); rerr == nil {
				rerr = host.WriteAtomic(e.Path, data, os.FileMode(e.Mode))
			}
		}
		if rerr != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", e.Path, rerr))
			continue
		}
		unitChanged = unitChanged || e.Kind == kindUnit || e.Kind == kindDropIn
	}
	for _, d := range m.CreatedDirs {
		left, err := os.ReadDir(d)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if len(left) == 0 {
			if err := os.Remove(d); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return unitChanged, errors.Join(errs...)
}

func runServeRevertWith(args []string, host installHost, stdout io.Writer) error {
	fs := flag.NewFlagSet("serve-revert", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "", "manifest.json of the serve-install run to undo (required)")
	force := fs.Bool("force", false, "revert even when a file was edited after that run")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *manifestPath == "" {
		return errors.New("serve-revert: --manifest is required")
	}
	data, err := os.ReadFile(*manifestPath)
	if err != nil {
		return fmt.Errorf("serve-revert: %w", err)
	}
	var m installManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("serve-revert: manifest %s: %w", *manifestPath, err)
	}
	// Before the edited check, which reads through a link, and not waived by
	// --force.
	for _, e := range m.Entries {
		if err := refuseSymlink(e.Path); err != nil {
			return fmt.Errorf("serve-revert: %w", err)
		}
	}
	if !*force {
		var edited []string
		for _, e := range m.Entries {
			cur, err := os.ReadFile(e.Path)
			if err != nil || sha256Hex(cur) != e.SHAAfter {
				edited = append(edited, e.Path)
			}
		}
		if len(edited) > 0 {
			return fmt.Errorf("serve-revert: refusing, nothing written: changed or missing since the serve-install run: %s (--force reverts anyway)", strings.Join(edited, ", "))
		}
	}
	reload, rerr := restoreEntries(host, m, m.Entries)
	if rerr == nil {
		for _, e := range m.Entries {
			verb := "restored"
			if e.Created {
				verb = "removed"
			}
			fmt.Fprintf(stdout, "%s %s: %s\n", e.Kind, e.Path, verb)
		}
	}
	if reload {
		if err := host.DaemonReload(); err != nil {
			return errors.Join(rerr, fmt.Errorf("serve-revert: daemon-reload: %w", err))
		}
		fmt.Fprintln(stdout, "daemon-reload: done; the unit is not restarted (serve-restart restarts it)")
	}
	if rerr != nil {
		return fmt.Errorf("serve-revert: %w", rerr)
	}
	return nil
}

// osInstallHost is the real boundary.
type osInstallHost struct{ systemctl string }

func (h osInstallHost) Show(unit string, props ...string) (map[string]string, error) {
	return osRestartHost{systemctl: h.systemctl}.show(unit, props...)
}

func (h osInstallHost) DaemonReload() error {
	_, err := exec.Command(h.systemctl, "daemon-reload").Output()
	return execError(err)
}

func (osInstallHost) WriteAtomic(path string, data []byte, mode os.FileMode) (err error) {
	// The commands refuse a link before their first write; this is the last line.
	if err := refuseSymlink(path); err != nil {
		return err
	}
	// A file being replaced keeps its own mode and owner.
	var replaced os.FileInfo
	if old, serr := os.Stat(path); serr == nil {
		mode, replaced = old.Mode().Perm(), old
	} else if !errors.Is(serr, fs.ErrNotExist) {
		return serr
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	if err = writeSynced(tmp, data, mode, replaced); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (osInstallHost) Now() time.Time { return time.Now() }
