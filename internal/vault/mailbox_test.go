package vault

import (
	"context"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestSharedMailboxRotatesWithArrivalsAndRestart(t *testing.T) {
	f := world()
	a, b, c, r := f.node(t), f.node(t), f.node(t), f.node(t)
	pair(t, a, b, r)
	pair(t, c, b, r)
	b.offline.Store(true)
	idle := f.calls.Load()
	if s := b.sync(t); s.Mailboxes != 1 || s.Failures != 0 || f.calls.Load() != idle+1 {
		t.Fatal("shared mailbox polled per sender")
	}
	store := func(src *endpoint) string {
		msg := src.send(t, b)
		src.retry(t, msg.ID, "stored")
		return msg.ID
	}
	first := store(a)
	for range p.MaxPage {
		store(c)
	}
	// Refusing A cannot prevent admission of C. The cursor must not forget A
	// after a restart, even if writers keep filling the end of this mailbox.
	check(t, b.Revoke(a.ID()))
	if s := b.sync(t); s.Mailboxes != 1 || s.Received != p.MaxPage-1 || s.Failures != 1 {
		t.Fatalf("page 1 %+v", s)
	}
	b.restart(t)
	check(t, b.Trust(a.ID(), Peer{Card: a.card, Allow: Permissions{Receive: true}, Via: []string{r.ID()}}, true))
	for range p.MaxPage {
		store(c)
	}
	if s := b.sync(t); s.Mailboxes != 1 || s.Received != 1 || s.Failures != 0 {
		t.Fatalf("snapshot tail %+v", s)
	}
	for range p.MaxPage {
		store(c)
	}
	if s := b.sync(t); s.Received != p.MaxPage || s.Failures != 0 {
		t.Fatalf("next pass %+v", s)
	}
	a.retry(t, first, "saved")
	if b.status(t).Inbox != p.MaxPage*2 {
		t.Fatal("wrong mailbox accounting")
	}
	check(t, b.Revoke(a.ID()))
	check(t, b.Revoke(c.ID()))
	if s := b.sync(t); s.Mailboxes != 0 {
		t.Fatal("poll continued after last revocation")
	}
}

func TestMailboxRejectsUntrustedSenderAndWrongRelay(t *testing.T) {
	f := world()
	a, b, c, r, wrong := f.node(t), f.node(t), f.node(t), f.node(t), f.node(t)
	pair(t, a, b, r)
	pair(t, c, b, wrong)
	b.offline.Store(true)
	pkt, err := c.self.Seal(b.card, p.Content{Text: "unsolicited"}, 3600, f.clock())
	check(t, err)
	b.network = transportFunc(func(ctx context.Context, card p.Card, q p.Request) (p.Response, error) {
		if card.ID == r.ID() && q.Op == "fetch" {
			return p.Response{After: 1, Items: []p.Item{{Seq: 1, Packet: pkt}}}, nil
		}
		return b.call(ctx, card, q)
	})
	if s := b.sync(t); s.Received != 0 || s.Failures != 1 || b.status(t).Inbox != 0 {
		t.Fatalf("bad route accepted: %+v", s)
	}
	f.now.Add(p.MaxCardTTL)
	if s := b.sync(t); s.Mailboxes != 0 {
		t.Fatal("expired consent still polling")
	}
}

func TestMailboxCursorValidation(t *testing.T) {
	target := pollTarget{After: 2, Through: 10}
	me := p.RandomID()
	for _, r := range []p.Response{
		{After: 2}, {After: 11}, {After: 4, Through: 11}, {After: 4, Through: 4},
		{After: 4, Through: 10, Items: []p.Item{{Seq: 5, Packet: p.Packet{Header: p.Header{To: me}}}}},
		{After: 4, Items: []p.Item{{Seq: 3, Packet: p.Packet{Header: p.Header{To: p.RandomID()}}}}},
		{After: 4, Items: []p.Item{{Seq: 3, Packet: p.Packet{Header: p.Header{To: me}}}, {Seq: 3, Packet: p.Packet{Header: p.Header{To: me}}}}},
	} {
		if validPage(target, r, me) {
			t.Fatalf("accepted bad cursor %+v", r)
		}
	}
	for _, req := range []p.Request{
		{Op: "fetch", Peer: p.RandomID()}, {Op: "fetch", After: 3}, {Op: "fetch", Through: 1},
		{Op: "fetch", After: 3, Through: 3}, {Op: "fetch", After: 3, Through: p.MaxRevision + 1},
	} {
		want(t, req.Validate(), p.ErrInvalid)
	}
}

func TestRevokedRelayDoesNotBlockUnrelatedRoutes(t *testing.T) {
	f := world()
	a, b, r, s := f.node(t), f.node(t), f.node(t), f.node(t)
	pair(t, a, b, r, s)
	check(t, a.Revoke(r.ID()))
	b.offline.Store(true)
	msg := a.send(t, b)
	pr := a.retry(t, msg.ID, "stored")
	if len(pr.Copies) != 1 || pr.Copies[0] != s.ID() || r.status(t).RelayEntries != 0 {
		t.Fatal("relay selection")
	}
	check(t, a.Revoke(s.ID()))
	b.offline.Store(false)
	a.retry(t, a.send(t, b).ID, "saved")
}

func TestIdleTicksBackOffButManualSyncIsImmediate(t *testing.T) {
	f := world()
	a, b, r := f.node(t), f.node(t), f.node(t)
	pair(t, a, b, r)
	polls := 0
	for n := range 720 {
		report, err := b.Tick(t.Context(), 16)
		check(t, err)
		polls += report.Mailboxes
		if n == 300 {
			b.restart(t)
		}
		f.now.Add(5)
	}
	if polls < 12 || polls > 22 {
		t.Fatalf("unexpected idle calls per hour %d", polls)
	}
	if int(f.calls.Load()) != polls {
		t.Fatal("unmeasured network activity")
	}
	b.offline.Store(true)
	msg := a.send(t, b)
	a.retry(t, msg.ID, "stored")
	if got := b.sync(t); got.Received != 1 {
		t.Fatal("manual poll delayed")
	}
	again, err := b.Tick(t.Context(), 16)
	check(t, err)
	if again.Mailboxes != 1 {
		t.Fatal("activity did not reset backoff")
	}
	b.restart(t)
	paused, err := b.Tick(t.Context(), 16)
	check(t, err)
	if paused.Mailboxes != 0 {
		t.Fatal("backoff did not survive restart")
	}
}
