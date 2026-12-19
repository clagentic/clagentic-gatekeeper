package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/internal/mintrecord"
)

// Exit statuses of `mint-record summary`. exitNoRecord is distinct so a caller
// can tell "there is nothing to read" from a refusal, and never mistakes it for
// a summary of zero mints.
const (
	exitRefused  = 1
	exitUsage    = 2
	exitNoRecord = 3
)

// noIdentity is the bucket for a record that carries no caller.
const noIdentity = "(no identity)"

func mintRecordUsage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  gatekeeper mint-record summary (--config <path> | --file <path>) [--since <duration or RFC 3339>] [--json]")
	fmt.Fprintln(w, "lines that are not records are counted as unparsed; blank lines are skipped")
	fmt.Fprintln(w, "exit: 0 summarised, 1 refused, 2 usage, 3 no record to read (mint_record_path unset or the file missing)")
}

// runMintRecord is the `mint-record` command. It reads the record file and
// writes nothing to it. now is the clock the window is measured against.
func runMintRecord(args []string, now func() time.Time, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "summary" {
		if len(args) > 0 {
			fmt.Fprintf(stderr, "mint-record: unknown subcommand %q\n", args[0])
		}
		mintRecordUsage(stderr)
		return exitUsage
	}
	fs := flag.NewFlagSet("mint-record summary", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file whose mint_record_path names the record")
	file := fs.String("file", "", "record file to read, instead of the config's mint_record_path")
	since := fs.String("since", "", "start of the window: a Go duration back from now (24h) or an RFC 3339 time; unset reads the whole file")
	asJSON := fs.Bool("json", false, "print the summary as one JSON object")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		mintRecordUsage(stderr)
		return exitUsage
	}
	if fs.NArg() != 0 || (*cfgPath == "") == (*file == "") {
		fmt.Fprintln(stderr, "mint-record summary: pass exactly one of --config and --file")
		mintRecordUsage(stderr)
		return exitUsage
	}
	end := now().UTC()
	start, err := parseSince(*since, end)
	if err != nil {
		fmt.Fprintln(stderr, err)
		mintRecordUsage(stderr)
		return exitUsage
	}

	path := *file
	if *cfgPath != "" {
		cfg, err := loadConfig(*cfgPath, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "mint-record: load config: %v\n", err)
			return exitRefused
		}
		if cfg.MintRecordPath == "" {
			fmt.Fprintf(stderr, "mint-record: no record to read: mint_record_path is not set in %s\n", *cfgPath)
			return exitNoRecord
		}
		path = cfg.MintRecordPath
	}

	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "mint-record: no record to read: %s does not exist\n", path)
		return exitNoRecord
	}
	if err != nil {
		fmt.Fprintf(stderr, "mint-record: %v\n", err)
		return exitRefused
	}
	defer f.Close()

	sum, err := summarize(f, start, end)
	if err != nil {
		fmt.Fprintf(stderr, "mint-record: read %s: %v\n", path, err)
		return exitRefused
	}
	sum.File = path
	if *asJSON {
		if err := json.NewEncoder(stdout).Encode(sum); err != nil {
			fmt.Fprintf(stderr, "mint-record: %v\n", err)
			return exitRefused
		}
		return 0
	}
	if _, err := io.WriteString(stdout, sum.text()); err != nil {
		fmt.Fprintf(stderr, "mint-record: write summary: %v\n", err)
		return exitRefused
	}
	return 0
}

// parseSince is the window start: zero for an empty value, a Go duration back
// from end, or an RFC 3339 time.
func parseSince(raw string, end time.Time) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	if d, err := time.ParseDuration(raw); err == nil {
		if d <= 0 {
			return time.Time{}, fmt.Errorf("mint-record: --since %q must be positive", raw)
		}
		return end.Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("mint-record: --since %q is neither a Go duration nor an RFC 3339 time", raw)
	}
	return t.UTC(), nil
}

type nameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type sourceCount struct {
	Source   string      `json:"source"`
	Count    int         `json:"count"`
	Subjects []nameCount `json:"subjects"`
}

type commandCount struct {
	Command  string        `json:"command"`
	Count    int           `json:"count"`
	Sources  []sourceCount `json:"sources"`
	Outcomes []nameCount   `json:"outcomes"`
}

// recordSummary is what the verb reports. Unparsed lines are never in Total.
type recordSummary struct {
	File     string         `json:"file"`
	Since    string         `json:"since,omitempty"`
	Until    string         `json:"until"`
	Total    int            `json:"total"`
	Unparsed int            `json:"unparsed"`
	Commands []commandCount `json:"commands"`
	Outcomes []nameCount    `json:"outcomes"`
}

// summarize counts the records of r whose time is in [start, end]; a zero start
// is the whole file. A line that is not a record with an RFC 3339 time is
// counted as unparsed and skipped; a blank line is skipped and not counted.
func summarize(r io.Reader, start, end time.Time) (recordSummary, error) {
	sum := recordSummary{Until: end.Format(time.RFC3339), Commands: []commandCount{}, Outcomes: []nameCount{}}
	if !start.IsZero() {
		sum.Since = start.Format(time.RFC3339)
	}
	type bucket struct {
		count    int
		sources  map[string]map[string]int
		outcomes map[string]int
	}
	byCommand := map[string]*bucket{}
	outcomes := map[string]int{}

	br := bufio.NewReader(r)
	for {
		line, err := br.ReadString('\n')
		if text := strings.TrimSpace(line); text != "" {
			var rec mintrecord.Record
			var at time.Time
			if jerr := json.Unmarshal([]byte(text), &rec); jerr == nil {
				at, jerr = time.Parse(time.RFC3339, rec.Time)
				if jerr != nil {
					rec.Time = ""
				}
			} else {
				rec.Time = ""
			}
			switch {
			case rec.Time == "":
				sum.Unparsed++
			case (!start.IsZero() && at.Before(start)) || at.After(end):
			default:
				cmd := rec.Command
				if cmd == "" {
					cmd = mintrecord.CommandMint
				}
				b := byCommand[cmd]
				if b == nil {
					b = &bucket{sources: map[string]map[string]int{}, outcomes: map[string]int{}}
					byCommand[cmd] = b
				}
				source, subject := noIdentity, ""
				if rec.Caller != nil {
					source, subject = rec.Caller.Source, rec.Caller.Subject
				}
				if b.sources[source] == nil {
					b.sources[source] = map[string]int{}
				}
				b.sources[source][subject]++
				b.count++
				b.outcomes[rec.Outcome]++
				outcomes[rec.Outcome]++
				sum.Total++
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return recordSummary{}, err
		}
	}

	for _, cmd := range sortedKeys(byCommand) {
		b := byCommand[cmd]
		cc := commandCount{Command: cmd, Count: b.count, Sources: []sourceCount{}, Outcomes: sortedCounts(b.outcomes)}
		for _, src := range sortedKeys(b.sources) {
			sc := sourceCount{Source: src, Subjects: []nameCount{}}
			for _, n := range sortedCounts(b.sources[src]) {
				sc.Count += n.Count
				if n.Name != "" {
					sc.Subjects = append(sc.Subjects, n)
				}
			}
			cc.Sources = append(cc.Sources, sc)
		}
		sum.Commands = append(sum.Commands, cc)
	}
	sum.Outcomes = sortedCounts(outcomes)
	return sum, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedCounts(m map[string]int) []nameCount {
	out := make([]nameCount, 0, len(m))
	for _, k := range sortedKeys(m) {
		out = append(out, nameCount{Name: k, Count: m[k]})
	}
	return out
}

// text is the human form of the summary.
func (s recordSummary) text() string {
	var b strings.Builder
	since := s.Since
	if since == "" {
		since = "(start of file)"
	}
	fmt.Fprintf(&b, "file: %s\nwindow: %s .. %s\ntotal: %d\nunparsed: %d\n", s.File, since, s.Until, s.Total, s.Unparsed)
	for _, c := range s.Commands {
		fmt.Fprintf(&b, "command %s: %d\n", c.Command, c.Count)
		for _, src := range c.Sources {
			fmt.Fprintf(&b, "  source %s: %d\n", src.Source, src.Count)
			for _, sub := range src.Subjects {
				fmt.Fprintf(&b, "    subject %s: %d\n", sub.Name, sub.Count)
			}
		}
		for _, o := range c.Outcomes {
			fmt.Fprintf(&b, "  outcome %s: %d\n", o.Name, o.Count)
		}
	}
	for _, o := range s.Outcomes {
		fmt.Fprintf(&b, "outcome %s: %d\n", o.Name, o.Count)
	}
	return b.String()
}
