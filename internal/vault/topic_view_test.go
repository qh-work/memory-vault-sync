package vault

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func TestExplicitRevisionInvalidatedByRestore(t *testing.T) {
	a := world().node(t)
	label := Labels{Topic: "hall"}
	before, err := a.SaveRevision("Room B12", label, "")
	check(t, err)
	if len(before) != 22 || oneHit(t, a, "hall").Revision() != before {
		t.Fatal("missing revision")
	}
	archive := filepath.Join(t.TempDir(), "save", "vault.bak")
	check(t, a.db.Backup(archive))
	check(t, a.db.Close())
	a.path = filepath.Join(t.TempDir(), "restore", "vault.db")
	_, err = s.Restore(a.path, archive, a.key)
	check(t, err)
	a.open(t, false)
	after := oneHit(t, a, "hall").Revision()
	if len(after) != 22 || before == after {
		t.Fatal("revision valid across restore")
	}
	_, err = a.SaveRevision("Room C14", label, before)
	want(t, err, p.ErrConflict)
	_, err = a.SaveRevision("Room C14", label, after)
	check(t, err)
}

func TestViewMatchesOneRecordEvenAfterAnEquivalentCorrection(t *testing.T) {
	a := world().node(t)
	var first, next TopicView
	topic := Labels{Topic: "Ａｔｌａｓ　room"}
	alias := Labels{Topic: "ATLAS   ROOM"}
	check(t, first.Save(a.Vault, "hall B12", topic, "attempt001"))
	want(t, next.Save(a.Vault, "hall C14", alias, ""), p.ErrConflict)
	next.Observe(oneHit(t, a, "hall"))
	check(t, first.Save(a.Vault, "hall C14", topic, "attempt002"))
	check(t, first.Save(a.Vault, "hall B12", topic, "attempt003"))
	// Text comparison would accept a stale update to a new copy of B12.
	want(t, next.Save(a.Vault, "hall D16", alias, "attempt004"), p.ErrConflict)
	want(t, next.Save(a.Vault, "hall B12", topic, "attempt001"), p.ErrConflict)
	next.Observe(oneHit(t, a, "hall"))
	check(t, next.Save(a.Vault, "hall D16", alias, "attempt004"))
	if got := a.status(t).Memories; got != 4 {
		t.Fatal(got)
	}

	// A durable replay returns the committed result without another write.
	var restarted TopicView
	check(t, restarted.Save(a.Vault, "hall D16", alias, "attempt004"))
	check(t, restarted.Save(a.Vault, "hall E18", alias, "attempt005"))
	if got := a.status(t).Memories; got != 5 {
		t.Fatal(got)
	}
	check(t, a.Forget(oneHit(t, a, "hall").Record.ID))
	want(t, restarted.Save(a.Vault, "hall D16", alias, ""), p.ErrConflict)
}

func TestOneWriterAdvancesAViewedHead(t *testing.T) {
	a := world().node(t)
	topic := Labels{Topic: "atlas"}
	check(t, a.SaveNote("hall B12", topic, ""))
	latest := oneHit(t, a, "atlas")
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := range cap(results) {
		wg.Go(func() {
			var view TopicView
			view.Observe(latest)
			results <- view.Save(a.Vault, fmt.Sprintf("hall %d", i), topic, "")
		})
	}
	wg.Wait()
	close(results)
	count := 0
	for err := range results {
		if err == nil {
			count++
		} else {
			want(t, err, p.ErrConflict)
		}
	}
	if count != 1 || a.status(t).Memories != 2 {
		t.Fatal("wrong number of successful changes", count)
	}
}

func TestViewEvictionRequiresAnotherRead(t *testing.T) {
	a := world().node(t)
	var view TopicView
	for i := 0; i <= len(view.recent); i++ {
		name := fmt.Sprintf("room%d", i)
		check(t, view.Save(a.Vault, "Opening "+name, Labels{Topic: name}, ""))
	}
	topic := Labels{Topic: "room0"}
	want(t, view.Save(a.Vault, "Updated room0", topic, ""), p.ErrConflict)
	e := oneHit(t, a, "room0")
	hidden := e
	hidden.Older = true
	view.Observe(hidden)
	want(t, view.Save(a.Vault, "Updated room0", topic, ""), p.ErrConflict)
	view.Observe(e)
	check(t, view.Save(a.Vault, "Updated room0", topic, ""))
}
