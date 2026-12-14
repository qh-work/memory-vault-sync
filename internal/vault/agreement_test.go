package vault

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func workPeers(t *testing.T, f *fixture) (*endpoint, *endpoint) {
	t.Helper()
	a, b := f.node(t), f.node(t)
	allow := Permissions{Send: true, Receive: true}
	a.allow(t, b, allow)
	b.allow(t, a, allow)
	return a, b
}

func offer(to *endpoint, text string) Post {
	return Post{Request: p.RandomID(), To: to.ID(), Text: text, Work: &p.Work{V: 1, Kind: "proposal"}}
}
func vote(to *endpoint, id, kind, text string) Post {
	r := Post{Request: p.RandomID(), To: to.ID(), ReplyTo: id, Work: &p.Work{V: 1, Kind: kind}}
	if kind == "agree" {
		r.Terms = p.Digest([]byte(text))
	}
	return r
}
func submit(t *testing.T, a *endpoint, post Post) string {
	t.Helper()
	j, e := a.Send(post)
	check(t, e)
	return j.ID
}
func checkAgreement(t *testing.T, n *endpoint, id, state string) Agreement {
	t.Helper()
	a, e := n.Agreement(id)
	check(t, e)
	if a.ID != id || a.State != state || a.Executable {
		t.Fatalf("bad local view: %+v", a)
	}
	return a
}
func deliverOffer(t *testing.T, a, b *endpoint, text string) string {
	t.Helper()
	id := submit(t, a, offer(b, text))
	a.retry(t, id, "saved")
	left := checkAgreement(t, a, id, "pending")
	right := checkAgreement(t, b, id, "pending")
	if left != right || left.Terms != p.Digest([]byte(text)) || left.Proposer != a.ID() || left.Respondent != b.ID() {
		t.Fatal("different statement or parties")
	}
	return id
}

func TestExplicitAgreementBindsOnePacketAndBothRoles(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	text := "北库同意周五试收两件，仅作安排"
	id := deliverOffer(t, a, b, text)
	other := deliverOffer(t, a, b, text)
	// Neither a signed delivery, a quotation nor a text reply is a vote.
	msg := Post{To: a.ID(), Text: "I agree", Request: p.RandomID(), ReplyTo: id}
	b.retry(t, submit(t, b, msg), "saved")
	checkAgreement(t, a, id, "pending")
	for _, bad := range []struct {
		actor  *endpoint
		p      Post
		reason error
	}{
		{a, vote(b, id, "agree", text), p.ErrAuth},
		{b, vote(a, id, "agree", text+" changed"), p.ErrConflict},
		{b, vote(a, p.RandomID(), "agree", text), p.ErrMissing},
	} {
		_, e := bad.actor.Send(bad.p)
		want(t, e, bad.reason)
	}
	d := vote(a, id, "agree", text)
	noHash := d
	noHash.Terms = ""
	_, e := b.Send(noHash)
	want(t, e, p.ErrInvalid)
	key := submit(t, b, d)
	if key != submit(t, b, d) {
		t.Fatal("lost idempotency")
	}
	changed := d
	changed.Terms = p.RandomID()
	_, e = b.Send(changed)
	want(t, e, p.ErrConflict)
	checkAgreement(t, b, id, "awaiting_receipt")
	checkAgreement(t, a, id, "pending")
	b.retry(t, key, "saved")
	a.restart(t)
	b.restart(t)
	for _, peer := range []*endpoint{a, b} {
		checkAgreement(t, peer, id, "agreed")
		checkAgreement(t, peer, other, "pending")
		if peer.status(t).Memories != 0 {
			t.Fatal("a vote created a note")
		}
	}
	// Repeating a choice with a fresh request cannot cast it twice.
	_, e = b.Send(vote(a, id, "agree", text))
	want(t, e, p.ErrConflict)
	_, e = b.Send(vote(a, id, "decline", ""))
	want(t, e, p.ErrConflict)
	check(t, b.Withdraw(id))
	check(t, b.Withdraw(id))
	checkAgreement(t, b, id, "withdrawn")
	checkAgreement(t, a, id, "agreed")
	stop := submit(t, b, vote(a, id, "withdraw", ""))
	b.retry(t, stop, "saved")
	checkAgreement(t, a, id, "withdrawn")
	_, e = b.Send(vote(a, id, "agree", text))
	want(t, e, p.ErrConflict)
	if submit(t, b, d) != key {
		t.Fatal("idempotent retry recreated a vote")
	}
	checkAgreement(t, b, id, "withdrawn")
}

func TestAgreementRefusesUnrelatedAndContradictoryVotes(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	c := f.node(t)
	a.allow(t, c, Permissions{Send: true, Receive: true})
	b.allow(t, c, Permissions{Send: true, Receive: true})
	id := deliverOffer(t, a, b, "blue")
	try := func(src, dst *endpoint, ref, kind string) error {
		t.Helper()
		v := p.Content{Work: &p.Work{V: 1, Kind: kind}, ReplyTo: ref}
		pkt, err := src.self.Seal(dst.card, v, 600, f.clock())
		check(t, err)
		_, _, err = dst.save(pkt, "")
		return err
	}
	want(t, try(c, a, id, "agree"), p.ErrAuth)
	want(t, try(c, b, id, "withdraw"), p.ErrAuth)
	want(t, try(a, b, id, "agree"), p.ErrAuth)
	want(t, try(b, a, p.RandomID(), "agree"), p.ErrMissing)
	untyped := a.send(t, b)
	a.retry(t, untyped.ID, "saved")
	want(t, try(b, a, untyped.ID, "agree"), p.ErrMissing)
	checkAgreement(t, a, id, "pending")
	check(t, try(b, a, id, "decline"))
	checkAgreement(t, a, id, "declined")
	check(t, try(b, a, id, "agree"))
	checkAgreement(t, a, id, "conflict")
	check(t, try(b, a, id, "agree"))
	checkAgreement(t, a, id, "conflict")
	check(t, try(b, a, id, "withdraw"))
	checkAgreement(t, a, id, "withdrawn")
	want(t, try(b, a, id, "agree"), p.ErrConflict)
	checkAgreement(t, a, id, "withdrawn")
}

func TestAgreementRespectsEpochConsumptionAndRestore(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	id := deliverOffer(t, a, b, "green")
	q := deliverOffer(t, a, b, "do not quote")
	check(t, b.Consume(q))
	_, err := b.Send(vote(a, q, "agree", "do not quote"))
	want(t, err, p.ErrAuth)
	old := submit(t, b, vote(a, id, "agree", "green"))
	backup := filepath.Join(t.TempDir(), "snap", "test.vault")
	check(t, b.db.Backup(backup))
	check(t, b.db.Close())
	b.path = filepath.Join(t.TempDir(), "restored", "vault.db")
	_, err = s.Restore(b.path, backup, b.key)
	check(t, err)
	b.open(t, false)
	_, err = b.Agreement(id)
	want(t, err, p.ErrAuth)
	b.retry(t, old, "blocked")
	d, err := b.ReceiveActive(0, 2)
	check(t, err)
	if len(d) != 1 || d[0].ID != "" || d[0].Text != "" || d[0].Work != nil {
		t.Fatal("restored work reactivated")
	}
	if b.status(t).Inbox != 1 {
		t.Fatal("lost operator history")
	}
	check(t, a.Revoke(b.ID()))
	_, err = a.Agreement(id)
	want(t, err, p.ErrAuth)
	check(t, a.Trust(b.ID(), Peer{Card: b.card, Allow: Permissions{Send: true, Receive: true}}, true))
	_, err = a.Agreement(id)
	want(t, err, p.ErrAuth)
}

func TestLastMinuteVetoAndExpiry(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	id := deliverOffer(t, a, b, "yellow")
	key := submit(t, b, vote(a, id, "agree", "yellow"))
	b.retry(t, key, "saved")
	f.now.Add(86400 - 5)
	checkAgreement(t, a, id, "agreed")
	check(t, a.Withdraw(id))
	cancel := submit(t, a, vote(b, id, "withdraw", ""))
	_, e := a.Cancel(cancel)
	check(t, e)
	checkAgreement(t, a, id, "withdrawn")
	next := submit(t, a, vote(b, id, "withdraw", ""))
	a.retry(t, next, "saved")
	checkAgreement(t, b, id, "withdrawn")
	f.now.Add(6)
	for _, v := range []*endpoint{a, b} {
		_, e = v.Agreement(id)
		want(t, e, p.ErrExpired)
		_, e = v.Sweep(100)
		check(t, e)
		_, e = v.Agreement(id)
		want(t, e, p.ErrMissing)
	}
	f.now.Add(-20)
	_, e = b.Agreement(id)
	want(t, e, p.ErrExpired)
}

func TestVotePendingWhenWithdrawalArrives(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	id := deliverOffer(t, a, b, "not a permission")
	key := submit(t, b, vote(a, id, "agree", "not a permission"))
	a.retry(t, submit(t, a, vote(b, id, "withdraw", "")), "saved")
	b.retry(t, key, "blocked")
	for _, v := range []*endpoint{a, b} {
		checkAgreement(t, v, id, "withdrawn")
	}
}

func TestConcurrentDecisionsAndBoundedProposalStorage(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	id := deliverOffer(t, a, b, "test")
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, k := range []string{"agree", "decline"} {
		wg.Go(func() { _, err := b.Send(vote(a, id, k, "test")); results <- err })
	}
	wg.Wait()
	close(results)
	n, conflicts := 0, 0
	for err := range results {
		switch {
		case err == nil:
			n++
		case errors.Is(err, p.ErrConflict):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if n != 1 || conflicts != 1 {
		t.Fatalf("votes %d conflicts %d", n, conflicts)
	}
	for range 63 {
		submit(t, a, offer(b, "bounded"))
	}
	_, err := a.Send(offer(b, "full"))
	want(t, err, p.ErrCapacity)
	f.now.Add(86401)
	_, err = a.Sweep(256)
	check(t, err)
	submit(t, a, offer(b, "new"))
}
