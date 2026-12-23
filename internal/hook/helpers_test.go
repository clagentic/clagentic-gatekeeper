//go:build linux

package hook

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/clagentic/clagentic-gatekeeper/internal/identity"
)

// fakeIssuer answers issue-session over a unix socket and lays out real
// delivery directories, so the adapter is exercised through the real client and
// the real filesystem. It is not the issuer: it grants whatever it is asked.
type fakeIssuer struct {
	t      *testing.T
	Socket string
	root   string

	mu       sync.Mutex
	sessions []identity.SessionRequest
	seq      int
	// answerDir, when set, is reported as the delivery directory as it stands,
	// with nothing created for it.
	answerDir string
	// answerAfter holds every answer back this long, or until the test ends.
	answerAfter time.Duration
	release     chan struct{}
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	base, err := os.MkdirTemp("", "gkh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	f := &fakeIssuer{t: t, root: filepath.Join(base, "spawn"), release: make(chan struct{})}
	if err := os.Mkdir(f.root, 0o700); err != nil {
		t.Fatal(err)
	}
	f.Socket = filepath.Join(base, "i.sock")
	l, err := net.Listen("unix", f.Socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+identity.PathIssueSession, f.session)
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	// Runs before the close above, so no handler outlives the test.
	t.Cleanup(func() { close(f.release) })
	return f
}

func (f *fakeIssuer) session(w http.ResponseWriter, r *http.Request) {
	var req identity.SessionRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.mu.Lock()
	hold := f.answerAfter
	f.mu.Unlock()
	if hold > 0 {
		select {
		case <-time.After(hold):
		case <-f.release:
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions = append(f.sessions, req)
	if f.answerDir != "" {
		_ = json.NewEncoder(w).Encode(identity.Issued{Token: "session-token", Dir: f.answerDir, ExpiresAt: time.Now().Unix() + 3600})
		return
	}
	f.seq++
	dir := filepath.Join(f.root, fmt.Sprintf("%010x-%032x", 0x6000000000+f.seq, f.seq))
	if err := os.Mkdir(dir, 0o700); err != nil {
		f.t.Error(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "tmp"), 0o700); err != nil {
		f.t.Error(err)
	}
	token := fmt.Sprintf("session-token-%d", f.seq)
	if err := os.WriteFile(filepath.Join(dir, identity.DeliveryFile), []byte(token+"\n"), 0o600); err != nil {
		f.t.Error(err)
	}
	_ = json.NewEncoder(w).Encode(identity.Issued{Token: token, Dir: dir, ExpiresAt: time.Now().Unix() + 3600})
}

// sessionRequests returns a copy taken under the lock, so a test never reads
// what a handler goroutine is still appending to.
func (f *fakeIssuer) sessionRequests() []identity.SessionRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]identity.SessionRequest(nil), f.sessions...)
}
