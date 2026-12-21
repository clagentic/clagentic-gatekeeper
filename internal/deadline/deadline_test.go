package deadline

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Annotate names the deadline in force and the phase that was running when it
// fired.
func TestAnnotate(t *testing.T) {
	cases := []struct {
		name   string
		parent time.Duration // 0: no parent deadline
		budget time.Duration
		// run drives phases under ctx, waits for the deadline and returns what
		// Annotate says while those phases are still unfinished.
		run  func(ctx context.Context) error
		want string
	}{
		{
			name:   "a parent deadline earlier than the budget is the one reported",
			parent: 50 * time.Millisecond, budget: 30 * time.Second,
			run: func(ctx context.Context) error {
				defer Begin(ctx, "p")()
				<-ctx.Done()
				return Annotate(ctx, ctx.Err())
			},
			want: "deadline of 50ms exceeded in p after ",
		},
		{
			name:   "the budget is reported when it is the earlier deadline",
			budget: 40 * time.Millisecond,
			run: func(ctx context.Context) error {
				defer Begin(ctx, "p")()
				<-ctx.Done()
				return Annotate(ctx, ctx.Err())
			},
			want: "deadline of 40ms exceeded in p after ",
		},
		{
			name:   "an outer phase is still named after an inner one ended",
			budget: 40 * time.Millisecond,
			run: func(ctx context.Context) error {
				defer Begin(ctx, "outer")()
				Begin(ctx, "inner")()
				<-ctx.Done()
				return Annotate(ctx, ctx.Err())
			},
			want: "in outer after ",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := context.Background()
			if tc.parent > 0 {
				var cancel context.CancelFunc
				parent, cancel = context.WithTimeout(parent, tc.parent)
				defer cancel()
			}
			ctx, _, cancel := Start(parent, tc.budget, nil)
			defer cancel()
			if err := tc.run(ctx); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Annotate = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
