package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// fixture keeps wall clocks deterministic. The integration suite also launches
// native binaries and crosses real TLS connections between independent files.
type fixture struct {
	now       atomic.Int64
	mu        sync.RWMutex
	endpoints map[string]*endpoint
	calls     atomic.Int64
}
type endpoint struct {
	*Vault
	f       *fixture
	path    string
	key     []byte
	card    p.Card
	dir     int64
	offline atomic.Bool
}
type transportFunc func(context.Context, p.Card, p.Request) (p.Response, error)

func (call transportFunc) Exchange(c context.Context, d p.Card, r p.Request) (p.Response, error) {
	return call(c, d, r)
}
func world() *fixture {
	f := &fixture{endpoints: map[string]*endpoint{}}
	f.now.Store(1800000000)
	return f
}
func (f *fixture) clock() time.Time { return time.Unix(f.now.Load(), 0) }
func (f *fixture) node(t testing.TB) *endpoint {
	t.Helper()
	e := &endpoint{f: f, path: filepath.Join(t.TempDir(), "private", "vault.db"), key: make([]byte, 32), dir: 128}
	rand.Read(e.key)
	e.open(t, true)
	t.Cleanup(func() {
		if err := e.db.Close(); err != nil {
			t.Error(err)
		}
	})
	f.mu.Lock()
	defer f.mu.Unlock()
	f.endpoints[e.ID()] = e
	var err error
	e.card, err = e.Card([]string{fmt.Sprintf("127.0.0.1:%d", 10000+len(f.endpoints))})
	check(t, err)
	return e
}
func (e *endpoint) open(t testing.TB, create bool) {
	t.Helper()
	db, err := s.Open(e.path, e.key, create)
	check(t, err)
	e.Vault, err = New(db, Options{Clock: e.f.clock, DirectoryLimit: e.dir, Transport: transportFunc(e.call)})
	check(t, err)
}
func (e *endpoint) restart(t testing.TB) {
	t.Helper()
	old := e.ID()
	check(t, e.db.Close())
	e.open(t, false)
	if old != e.ID() {
		t.Fatal("identity changed")
	}
}
func (e *endpoint) call(ctx context.Context, c p.Card, r p.Request) (p.Response, error) {
	e.f.calls.Add(1)
	e.f.mu.RLock()
	dest := e.f.endpoints[c.ID]
	e.f.mu.RUnlock()
	if ctx.Err() != nil || dest == nil || dest.offline.Load() {
		return p.Response{}, p.ErrOffline
	}
	out, err := dest.Handle(e.ID(), r)
	if err != nil {
		return p.Response{Error: p.Code(err)}, nil
	}
	return out, nil
}
func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func want(t testing.TB, err, expected error) {
	t.Helper()
	if !errors.Is(err, expected) {
		t.Fatalf("got %v, want %v", err, expected)
	}
}
func (e *endpoint) allow(t testing.TB, other *endpoint, allow Permissions, via ...string) {
	t.Helper()
	check(t, e.Trust(other.ID(), Peer{Card: other.card, Allow: allow, Via: via}, false))
}
func (e *endpoint) note(t testing.TB, text string) string {
	t.Helper()
	id, err := e.Remember(Note{Request: p.RandomID(), Kind: "fact", Text: text})
	check(t, err)
	return id
}
func pair(t testing.TB, a, b *endpoint, relays ...*endpoint) {
	t.Helper()
	var via []string
	for _, r := range relays {
		via = append(via, r.ID())
		a.allow(t, r, Permissions{Relay: true})
		b.allow(t, r, Permissions{Relay: true})
		check(t, r.SetLane(Lane{a.ID(), b.ID(), a.now().Unix() + 14*86400, 256, 4 << 20}))
	}
	a.allow(t, b, Permissions{Send: true, Share: true}, via...)
	b.allow(t, a, Permissions{Receive: true, Import: true}, via...)
}
func (e *endpoint) send(t testing.TB, to *endpoint, memories ...string) Progress {
	t.Helper()
	msg, err := e.Send(Post{Request: p.RandomID(), To: to.ID(), Text: "synthetic inbox note", Memories: memories})
	check(t, err)
	return msg
}
func (e *endpoint) status(t testing.TB) Status {
	t.Helper()
	s, err := e.Status()
	check(t, err)
	return s
}
func (e *endpoint) retry(t testing.TB, id, state string) Progress {
	t.Helper()
	msg, err := e.Retry(t.Context(), id)
	check(t, err)
	if msg.State != state {
		t.Fatalf("wanted %s, got %s, last error %s", state, msg.State, msg.LastError)
	}
	return msg
}
func (e *endpoint) sync(t testing.TB) SyncReport {
	t.Helper()
	r, err := e.Sync(t.Context(), 32)
	check(t, err)
	return r
}
