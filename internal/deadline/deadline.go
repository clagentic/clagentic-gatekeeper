// Package deadline bounds one mint with a time budget and says which phase of
// it was running when the budget ran out. It is a leaf: it holds no I/O of its
// own beyond an optional timing writer, so the packages that call a broker or
// GitHub can use it without importing each other.
//
// A caller starts a Tracker with Start, which returns a context carrying both
// the deadline and the tracker. Each slow step brackets itself with Begin, and
// builds its HTTP client with Client so the client's own timeout is the time
// left in the budget.
package deadline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

type ctxKey struct{}

// Tracker records the phases of one mint. The zero value is not usable; get one
// from Start.
type Tracker struct {
	budget time.Duration
	timing io.Writer
	begun  time.Time

	mu sync.Mutex
	// stalled is the first phase to end after the budget had run out, which is
	// the innermost one when phases nest.
	stalled        string
	stalledElapsed time.Duration
	// current is the innermost phase in flight, so a budget that runs out
	// between the Begin and end calls of a phase is still named.
	current      string
	currentBegun time.Time
}

// Start returns ctx bounded by budget and carrying a Tracker. A non-nil timing
// receives one line per finished phase; nil writes nothing. Call the returned
// cancel when the mint is over.
func Start(parent context.Context, budget time.Duration, timing io.Writer) (context.Context, *Tracker, context.CancelFunc) {
	t := &Tracker{timing: timing, begun: time.Now()}
	ctx, cancel := context.WithTimeout(parent, budget)
	// The deadline in force is the earlier of budget and the parent's own, so
	// that is what a message must report; the clock reads either side of
	// WithTimeout differ by microseconds, hence the rounding.
	dl, _ := ctx.Deadline()
	t.budget = dl.Sub(t.begun).Round(10 * time.Millisecond)
	return context.WithValue(ctx, ctxKey{}, t), t, cancel
}

// Begin marks the start of the named phase and returns the function that ends
// it. With no Tracker in ctx it does nothing, so a package that runs outside a
// bounded mint (serve) is unaffected.
func Begin(ctx context.Context, name string) func() {
	t, _ := ctx.Value(ctxKey{}).(*Tracker)
	if t == nil {
		return func() {}
	}
	started := time.Now()
	t.mu.Lock()
	outer, outerBegun := t.current, t.currentBegun
	t.current, t.currentBegun = name, started
	t.mu.Unlock()
	return func() {
		took := time.Since(started)
		t.mu.Lock()
		if t.stalled == "" && expired(ctx) {
			t.stalled, t.stalledElapsed = name, took
		}
		// Back to the enclosing phase, so it is still named if the budget runs
		// out after this inner one ends.
		t.current, t.currentBegun = outer, outerBegun
		t.mu.Unlock()
		if t.timing != nil {
			fmt.Fprintf(t.timing, "gatekeeper timing: %s %s\n", name, took.Round(time.Millisecond))
		}
	}
}

// expired reports whether ctx's deadline has passed, by the context's own state
// or by the clock: an http.Client timeout set from the same deadline can fire a
// moment before the context's timer does.
func expired(ctx context.Context) bool {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	dl, ok := ctx.Deadline()
	return ok && !time.Now().Before(dl)
}

// Expired reports whether err, or the state of ctx, means the budget ran out.
func Expired(ctx context.Context, err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
}

// Client is the HTTP client for a call made under ctx: its timeout is the time
// left in ctx's budget. With no deadline in ctx it is http.DefaultClient, the
// behaviour of a caller that is not under a mint.
func Client(ctx context.Context) *http.Client {
	dl, ok := ctx.Deadline()
	if !ok {
		return http.DefaultClient
	}
	left := time.Until(dl)
	if left <= 0 {
		// A zero or negative Timeout means no timeout at all.
		left = time.Nanosecond
	}
	return &http.Client{Timeout: left}
}

// Annotate returns err unchanged unless the budget ran out; then it names the
// budget, the phase that was running and the elapsed time, and still wraps err.
// ctx is the context Start returned.
func Annotate(ctx context.Context, err error) error {
	if err == nil || !Expired(ctx, err) {
		return err
	}
	t, _ := ctx.Value(ctxKey{}).(*Tracker)
	if t == nil {
		return err
	}
	t.mu.Lock()
	phase, phaseTook := t.stalled, t.stalledElapsed
	if phase == "" && t.current != "" {
		phase, phaseTook = t.current, time.Since(t.currentBegun)
	}
	t.mu.Unlock()
	total := time.Since(t.begun).Round(time.Millisecond)
	if phase == "" {
		return fmt.Errorf("deadline of %s exceeded between phases after %s: %w", t.budget, total, err)
	}
	return fmt.Errorf("deadline of %s exceeded in %s after %s (phase ran %s): %w", t.budget, phase, total, phaseTook.Round(time.Millisecond), err)
}
