// Command livetest runs the real gatekeeper binary through its caller shapes in
// a private temporary directory and prints one JSON line per shape:
//
//	{"shape":"...","status":"pass|fail|skip","reason":"..."}
//
// followed by a {"summary":{...}} line. It exits non-zero when any shape fails.
// It touches nothing outside its temporary directory except the build cache of
// the Go toolchain. See docs/LIVE-TEST.md.
package main

import (
	"context"
	"flag"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/clagentic/clagentic-gatekeeper/internal/livetest"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	var opts livetest.Options
	var shapes listFlag
	fs := flag.NewFlagSet("livetest", flag.ContinueOnError)
	fs.StringVar(&opts.Source, "source", ".", "module root to build the binary from")
	fs.StringVar(&opts.Binary, "binary", "", "use this prebuilt gatekeeper binary instead of building")
	fs.StringVar(&opts.TempParent, "temp-dir", "", "directory to create the private working directory in (default: the system temporary directory)")
	fs.Var(&shapes, "shape", "run only the shapes whose name starts with this prefix; repeatable; a prefix that matches no shape fails the run")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	opts.Shapes = shapes

	// Interrupt and termination cancel the context; Run then stops what it
	// started and removes its directory before it returns.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	code := livetest.Run(ctx, opts, os.Stdout)
	stop()
	os.Exit(code)
}
