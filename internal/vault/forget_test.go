package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	"testing"
)

func TestForgetPendingSharesAndNoResurrection(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	pair(t, a, b)
	n := Note{Kind: "note", Text: "cerulean topic", Tags: []string{"湖蓝"}, Request: "forget-test"}
	id, err := a.Remember(n)
	check(t, err)
	m1, m2 := a.send(t, b, id), a.send(t, b, id)
	want(t, a.Forget(id), p.ErrBusy)
	pending, err := a.Sharing(id)
	check(t, err)
	if len(pending) != 2 || pending[0].ID != m1.ID || pending[1].ID != m2.ID {
		t.Fatal("lost reference")
	}
	for range 2 {
		cancelled, err := a.Cancel(m1.ID)
		check(t, err)
		if cancelled.State != "cancelled_unconfirmed" {
			t.Fatal("unexpected status")
		}
	}
	a.restart(t)
	want(t, a.Forget(id), p.ErrBusy)
	a.retry(t, m2.ID, "saved")
	check(t, a.Forget(id))
	check(t, a.Forget(id))
	a.restart(t)
	_, err = a.Remember(n)
	want(t, err, p.ErrMissing)
	_, err = a.Inspect(id)
	want(t, err, p.ErrMissing)
	h, err := a.Recall("湖蓝 cerulean", 4)
	check(t, err)
	if h.Postings != 0 || len(h.Hits) != 0 || a.status(t).Memories != 0 || a.sync(t).Attempted != 0 {
		t.Fatal("local deletion incomplete")
	}
	if b.status(t).Inbox != 1 {
		t.Fatal("cancelled message sent")
	}
	check(t, b.Accept(m2.ID, []string{id}))
	check(t, b.Forget(id))
	want(t, b.Accept(m2.ID, []string{id}), p.ErrMissing)
	check(t, b.Consume(m2.ID))
	if b.status(t).Memories != 0 {
		t.Fatal("reimported")
	}
}

func TestForgettingCorrectionDoesNotReviveStaleEvidence(t *testing.T) {
	a := world().node(t)
	base := a.note(t, "original synthetic data")
	newer, err := a.Remember(Note{Request: "newer-version", Kind: "correction", Text: "revised answer", Links: Links{Supersedes: []string{base}}})
	check(t, err)
	other, err := a.Remember(Note{Request: "competing-claim", Kind: "note", Text: "other evidence", Links: Links{Conflicts: []string{newer}}})
	check(t, err)
	check(t, a.Forget(newer))
	got, err := a.Recall("original revised", 1)
	check(t, err)
	if len(got.Hits) != 0 {
		t.Fatal("resurrected")
	}
	e, err := a.Inspect(other)
	check(t, err)
	if e.State != "current" {
		t.Fatal("forgotten conflict")
	}
	_, err = a.Remember(Note{Request: "refer-removed", Kind: "note", Text: "incomplete link", Links: Links{Related: []string{newer}}})
	want(t, err, p.ErrMissing)
}
