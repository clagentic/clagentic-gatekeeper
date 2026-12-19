package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// summaryNow is the clock the window is measured against.
var summaryNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

// summaryRecord is a record file: lines from every source, one with no caller,
// one written before the command field existed, one outside the 24h window and
// two that are not records.
const summaryRecord = `{"time":"2026-12-19T01:00:00Z","command":"mint","role":"builder","caller":{"subject":"a","source":"assertion","grade":"workload"},"requested_repositories":[],"outcome":"ok"}
{"time":"2026-12-19T02:00:00Z","command":"mint","role":"builder","caller":{"subject":"a","source":"assertion","grade":"workload"},"requested_repositories":[],"outcome":"error","failure_category":"entitlement"}
{"time":"2026-12-19T03:00:00Z","role":"reviewer","caller":{"subject":"b","source":"configured","grade":"harness"},"requested_repositories":[],"outcome":"ok"}
{"time":"2026-12-19T04:00:00Z","command":"mint","role":"merger","caller":{"subject":"c","source":"sidecar"},"requested_repositories":[],"outcome":"ok"}
{"time":"2026-12-19T05:00:00Z","command":"mint","role":"merger","caller":{"subject":"d","source":"builtin"},"requested_repositories":[],"outcome":"ok"}
{"time":"2026-12-19T06:00:00Z","command":"mint","role":"builder","requested_repositories":[],"outcome":"error","failure_category":"config"}
{"time":"2026-12-19T07:00:00Z","command":"mint-a2a","audience":"peer","caller":{"subject":"b","source":"configured","grade":"harness"},"requested_repositories":[],"outcome":"ok"}
{"time":"2026-12-17T07:00:00Z","command":"mint","role":"builder","caller":{"subject":"a","source":"assertion"},"requested_repositories":[],"outcome":"ok"}
this is not json

{"time":"not a time","outcome":"ok"}
`

func TestMintRecordSummary(t *testing.T) {
	wantWindow := recordSummary{
		Since: "2026-12-18T12:00:00Z", Until: "2026-12-19T12:00:00Z", Total: 7, Unparsed: 2,
		Commands: []commandCount{
			{Command: "mint", Count: 6,
				Sources: []sourceCount{
					{Source: noIdentity, Count: 1, Subjects: []nameCount{}},
					{Source: "assertion", Count: 2, Subjects: []nameCount{{"a", 2}}},
					{Source: "builtin", Count: 1, Subjects: []nameCount{{"d", 1}}},
					{Source: "configured", Count: 1, Subjects: []nameCount{{"b", 1}}},
					{Source: "sidecar", Count: 1, Subjects: []nameCount{{"c", 1}}},
				},
				Outcomes: []nameCount{{"error", 2}, {"ok", 4}}},
			{Command: "mint-a2a", Count: 1,
				Sources:  []sourceCount{{Source: "configured", Count: 1, Subjects: []nameCount{{"b", 1}}}},
				Outcomes: []nameCount{{"ok", 1}}},
		},
		Outcomes: []nameCount{{"error", 2}, {"ok", 5}},
	}
	rows := []struct {
		name string
		// record is the file content; missing leaves the file absent and
		// unsetPath leaves mint_record_path out of the config.
		record    string
		missing   bool
		unsetPath bool
		viaFile   bool
		since     string
		code      int
		errSub    string
		want      *recordSummary // compared after File is cleared
		text      []string       // run without --json; stdout must contain each
		failOut   bool           // stdout refuses writes; run without --json
	}{
		{name: "AC1 the window excludes older lines and groups by command, source, subject and outcome", record: summaryRecord, since: "24h", want: &wantWindow},
		{name: "AC1 an RFC 3339 since is the same window", record: summaryRecord, since: "2026-12-18T12:00:00Z", want: &wantWindow},
		{name: "AC1 --file reads the file without a config", record: summaryRecord, viaFile: true, since: "24h", want: &wantWindow},
		{name: "AC8 no --since reads the whole file and a legacy line counts as mint", record: summaryRecord, want: func() *recordSummary {
			w := wantWindow
			w.Since, w.Total = "", 8
			w.Commands = append([]commandCount(nil), w.Commands...)
			w.Commands[0].Count = 7
			w.Commands[0].Sources = append([]sourceCount(nil), w.Commands[0].Sources...)
			w.Commands[0].Sources[1] = sourceCount{Source: "assertion", Count: 3, Subjects: []nameCount{{"a", 3}}}
			w.Commands[0].Outcomes = []nameCount{{"error", 2}, {"ok", 5}}
			w.Outcomes = []nameCount{{"error", 2}, {"ok", 6}}
			return &w
		}()},
		{name: "AC2 mint_record_path unset", record: summaryRecord, unsetPath: true, code: exitNoRecord, errSub: "mint_record_path is not set"},
		{name: "AC2 the file is missing", missing: true, code: exitNoRecord, errSub: "does not exist"},
		{name: "AC2 --file names a missing file", missing: true, viaFile: true, code: exitNoRecord, errSub: "does not exist"},
		{name: "an empty file is a summary of zero, not a missing record", record: "", since: "24h", want: &recordSummary{
			Since: "2026-12-18T12:00:00Z", Until: "2026-12-19T12:00:00Z", Commands: []commandCount{}, Outcomes: []nameCount{}}},
		{name: "the text form carries the same counts", record: summaryRecord, viaFile: true, since: "24h", text: []string{
			"total: 7\n", "unparsed: 2\n", "command mint: 6\n", "command mint-a2a: 1\n", "  source (no identity): 1\n", "    subject a: 2\n", "outcome error: 2\n"}},
		{name: "a write error on stdout exits non-zero with a stderr line", record: summaryRecord, viaFile: true, failOut: true, code: exitRefused, errSub: "write summary"},
		{name: "a bad --since is usage", record: summaryRecord, since: "yesterday", code: exitUsage, errSub: "--since"},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			recPath := filepath.Join(dir, "mints.jsonl")
			if !tc.missing {
				if err := os.WriteFile(recPath, []byte(tc.record), 0o600); err != nil {
					t.Fatal(err)
				}
				old := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
				if err := os.Chtimes(recPath, old, old); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"summary"}
			if tc.text == nil && !tc.failOut {
				args = append(args, "--json")
			}
			if tc.viaFile {
				args = append(args, "--file", recPath)
			} else {
				cfg := "github:\n  owner: example-org\n"
				if !tc.unsetPath {
					cfg += "mint_record_path: " + recPath + "\n"
				}
				cfgPath := filepath.Join(dir, "config.yaml")
				if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--config", cfgPath)
			}
			if tc.since != "" {
				args = append(args, "--since", tc.since)
			}
			before := dirState(t, dir)

			var stdout, stderr bytes.Buffer
			var out io.Writer = &stdout
			if tc.failOut {
				out = failingWriter{}
			}
			code := runMintRecord(args, func() time.Time { return summaryNow }, out, &stderr)
			if code != tc.code {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tc.code, stderr.String())
			}
			if tc.errSub != "" && !strings.Contains(stderr.String(), tc.errSub) {
				t.Errorf("stderr %q lacks %q", stderr.String(), tc.errSub)
			}
			if after := dirState(t, dir); !reflect.DeepEqual(before, after) {
				t.Errorf("the run changed the directory (bytes or mtime):\nbefore %v\nafter  %v", before, after)
			}
			if tc.text != nil {
				for _, want := range tc.text {
					if !strings.Contains(stdout.String(), want) {
						t.Errorf("text lacks %q:\n%s", want, stdout.String())
					}
				}
				return
			}
			if tc.want == nil {
				if stdout.Len() != 0 {
					t.Errorf("a run with no summary printed counts: %q", stdout.String())
				}
				return
			}
			var got recordSummary
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("stdout is not the summary object: %v: %s", err, stdout.String())
			}
			if got.File != recPath {
				t.Errorf("file = %q, want %q", got.File, recPath)
			}
			got.File = ""
			if !reflect.DeepEqual(got, *tc.want) {
				t.Errorf("summary =\n%+v\nwant\n%+v", got, *tc.want)
			}
		})
	}
}

// failingWriter is a stdout that refuses every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write refused") }
