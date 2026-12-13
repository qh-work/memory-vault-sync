package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func TestMissDiagnostics(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	e := &experiment{dir: filepath.Join(t.TempDir(), "measure"), ctx: ctx, cancel: cancel}
	t.Cleanup(e.close)
	node := func(router bool) *endpoint {
		t.Helper()
		n, err := e.create(router, router)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	publish := func(r, target *endpoint) {
		t.Helper()
		if _, err := r.Handle(target.ID(), p.Request{Op: "publish", Card: &target.card}); err != nil {
			t.Fatal(err)
		}
	}
	stopped, silent, live := node(true), node(true), node(true)
	routers := []*endpoint{stopped, silent, live}
	a, b, c := node(false), node(false), node(false)
	publish(stopped, a)
	publish(silent, b)
	publish(silent, c)
	publish(live, c)
	stopped.stop()
	<-stopped.done
	silent.lookupDelay.Store(int64(silentDelay))
	live.lookupDelay.Store(int64(time.Second))
	newer, err := c.Card([]string{"127.0.0.1:1234"})
	if err != nil {
		t.Fatal(err)
	}
	before, err := live.Status()
	if err != nil {
		t.Fatal(err)
	}
	if diagnoseMisses(routers, nil) != nil {
		t.Fatal("unexpected diagnostics for a successful run")
	}
	got := diagnoseMisses(routers, []lookupMiss{
		{&a.card, true}, {&b.card, false}, {&newer, true},
		{&c.card, false}, {&c.card, true},
	})
	if *got != (missStats{NoCopy: 3, NoReply: 1, SearchMiss: 1}) {
		t.Fatalf("wrong diagnosis %+v", got)
	}
	if after, err := live.Status(); err != nil || after != before {
		t.Fatalf("inspection changed the fixture %+v %v", after, err)
	}
	// An unreadable directory is inconclusive, not evidence of replica loss.
	if err := live.db.Update(func(tx *s.Tx) error {
		return s.Put(tx, "directory", tx.Blind("directory", a.ID()), "bad fixture")
	}); err != nil {
		t.Fatal(err)
	}
	got = diagnoseMisses(routers, []lookupMiss{{&a.card, true}})
	if *got != (missStats{Unknown: 1}) {
		t.Fatalf("wrong read-error diagnosis %+v", got)
	}
}

func TestOverlayMissPartition(t *testing.T) {
	// The fixed topology leaves several readers with their sole seed down.
	// Random identities still determine which published copies survive.
	r := report{Agents: 16, Workers: 4, Failed: map[string]int{}}
	if err := run(&r, 0, 1, 0, 10, 60, 1, 1, 0, 1, 0, false); err != nil {
		t.Fatal(err)
	}
	m := r.Routing.Misses
	n := r.Failed["unresolved"]
	if n == 0 || m == nil || m.Unknown != 0 || n != m.NoCopy+m.NoReply+m.SearchMiss ||
		m.NoReply > r.Routing.NoLiveSeed || r.Routing.Found+n != r.Expected ||
		r.Complete+n != r.Expected || r.Latency.Samples != r.Complete {
		t.Fatalf("inconsistent miss accounting %+v, %+v", r, m)
	}
}
