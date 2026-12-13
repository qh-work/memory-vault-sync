package vault

import (
	"bytes"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func directChat(a, b *endpoint) Chat {
	return Chat{ID: b.ID(), Bind: a.card.Endpoints[0], Scope: link.Loopback}
}

func TestChatPinRenewRevoke(t *testing.T) {
	f := world()
	a, b, other := f.node(t), f.node(t), f.node(t)
	const name = "private_blue_contact"
	c := directChat(a, b)
	open := c
	open.ID = ""
	_, err := a.RenewID(name)
	want(t, err, p.ErrMissing)
	check(t, a.CheckChat(name, open))
	want(t, a.BindChat(name, open, b.card), p.ErrAuth)
	check(t, a.BindChat(name, c, b.card))
	a.restart(t)
	got, err := a.Chat(name)
	check(t, err)
	peer, err := a.Peer(b.ID())
	check(t, err)
	if c != got || peer.Allow != (Permissions{Send: true, Receive: true}) || len(peer.Via) != 0 {
		t.Fatal("pair did not preserve host choices")
	}
	raw, err := os.ReadFile(a.path)
	check(t, err)
	for _, marker := range []string{name, a.ID(), b.ID(), c.Bind, b.card.Endpoints[0]} {
		if bytes.Contains(raw, []byte(marker)) {
			t.Fatal("pair information in plaintext")
		}
	}
	want(t, a.CheckChat(name, open), p.ErrConflict)
	want(t, a.BindChat(name, directChat(a, other), other.card), p.ErrConflict)
	want(t, a.BindChat("other", c, b.card), p.ErrConflict)
	want(t, a.BindChat(name, c, b.card), p.ErrConflict)
	early, err := b.self.Card(b.card.Endpoints, b.card.Revision+1, f.clock().Add(-time.Minute))
	check(t, err)
	want(t, a.BindChat(name, c, early), p.ErrConflict)

	// Explicit renewal is possible after a card expires. Reusing the old
	// card or changing scope is not.
	f.now.Add(p.MaxCardTTL + 1)
	_, err = a.Chat(name)
	want(t, err, p.ErrExpired)
	pin, err := a.RenewID(name)
	check(t, err)
	if pin != b.ID() {
		t.Fatal("renewal lost original identity")
	}
	_, err = a.Chat(name)
	want(t, err, p.ErrExpired)
	check(t, a.CheckChat(name, c))
	want(t, a.BindChat(name, c, b.card), p.ErrExpired)
	_, err = a.PairCard([]string{"127.0.0.1:6107"})
	check(t, err)
	fresh, err := b.PairCard(b.card.Endpoints)
	check(t, err)
	changed := c
	changed.Scope, changed.Bind = link.LAN, "192.168.1.4:6107"
	want(t, a.CheckChat(name, changed), p.ErrConflict)
	c.Bind = "127.0.0.1:6107"
	check(t, a.BindChat(name, c, fresh))
	got, err = a.Chat(name)
	check(t, err)
	if got != c {
		t.Fatal("renewed binding lost")
	}
	queued := a.send(t, b)
	check(t, a.Unpair(name))
	check(t, a.Unpair(name))
	a.restart(t)
	a.retry(t, queued.ID, "blocked")
	_, err = a.Chat(name)
	want(t, err, p.ErrAuth)
	_, err = a.RenewID(name)
	want(t, err, p.ErrAuth)
	want(t, a.CheckChat(name, c), p.ErrAuth)
	want(t, a.CheckChat(name, directChat(a, other)), p.ErrConflict)
	check(t, a.Trust(b.ID(), Peer{Card: fresh, Allow: peer.Allow}, true))
	_, err = a.Chat(name)
	want(t, err, p.ErrAuth)
	want(t, a.Unpair(name), p.ErrAuth)
	_, err = a.Peer(b.ID())
	check(t, err)
}

func TestChatRejectInvalidAndPreexistingContacts(t *testing.T) {
	f := world()
	a, b, relay := f.node(t), f.node(t), f.node(t)
	c := directChat(a, b)
	for _, name := range []string{"", "peer", "local", "Agent", "a/a", "blue ", "0alice", "averylongaliasover24chars"} {
		want(t, a.CheckChat(name, c), p.ErrInvalid)
	}
	for _, bad := range []Chat{
		{ID: "bad", Bind: c.Bind, Scope: c.Scope},
		{ID: a.ID(), Bind: c.Bind, Scope: c.Scope},
		{ID: b.ID(), Bind: c.Bind, Scope: link.LAN},
		{ID: b.ID(), Bind: "127.0.0.1:0", Scope: c.Scope},
		{ID: b.ID(), Bind: "localhost:9001", Scope: c.Scope},
		{ID: b.ID(), Bind: c.Bind, Via: relay.ID(), Scope: c.Scope},
		{ID: b.ID(), Via: b.ID(), Scope: c.Scope},
		{ID: b.ID(), Via: a.ID(), Scope: c.Scope},
		{ID: b.ID(), Via: relay.ID(), Scope: c.Scope},
	} {
		if a.CheckChat("blue", bad) == nil {
			t.Fatal("invalid preflight")
		}
	}
	want(t, a.BindChat("blue", c, relay.card), p.ErrAuth)
	fake := b.card
	fake.Signature = nil
	want(t, a.BindChat("blue", c, fake), p.ErrAuth)
	for _, addrs := range [][]string{nil, a.card.Endpoints, {"10.0.0.7:2000"}, {"127.0.0.1:123", "127.0.0.1:124"}} {
		wrong, err := b.self.Card(addrs, 2, f.clock())
		check(t, err)
		want(t, a.BindChat("blue", c, wrong), p.ErrAuth)
	}
	router, err := b.self.Advertise(b.card.Endpoints, 2, f.clock(), true)
	check(t, err)
	want(t, a.BindChat("blue", c, router), p.ErrAuth)
	_, err = a.Chat("blue")
	want(t, err, p.ErrMissing)
	a.allow(t, b, Permissions{Receive: true})
	want(t, a.BindChat("blue", c, b.card), p.ErrConflict)
	check(t, a.Revoke(b.ID()))
	want(t, a.BindChat("blue", c, b.card), p.ErrAuth)
}

func TestChatInboxPerSenderAndNoAttachments(t *testing.T) {
	f := world()
	a, b, c := f.node(t), f.node(t), f.node(t)
	check(t, a.BindChat("blue", directChat(a, b), b.card))
	check(t, a.BindChat("red", directChat(a, c), c.card))
	record, err := b.Inspect(b.note(t, "not chat"))
	check(t, err)
	attached, err := b.self.Seal(a.card, p.Content{Text: "ignored", Records: []p.Record{record.Record}}, 300, f.clock())
	check(t, err)
	_, _, err = a.save(attached, "")
	want(t, err, p.ErrAuth)
	_, err = a.Send(Post{Request: p.RandomID(), To: b.ID(), Memories: []string{a.note(t, "local")}})
	want(t, err, p.ErrAuth)

	var ids []string
	for i := range 3 {
		for range p.MaxPage + 1 {
			noise, err := c.self.Seal(a.card, p.Content{Text: "other"}, 300, f.clock())
			check(t, err)
			_, _, err = a.save(noise, "")
			check(t, err)
		}
		msg, err := b.self.Seal(a.card, p.Content{Text: "selected"}, 300, f.clock())
		check(t, err)
		ids = append(ids, msg.ID())
		for n := range 2 {
			_, fresh, err := a.save(msg, "")
			check(t, err)
			if fresh != (n == 0) {
				t.Fatal("unexpected duplicate")
			}
		}
		if i == 1 {
			a.restart(t)
			b.card, err = b.PairCard(b.card.Endpoints)
			check(t, err)
			check(t, a.BindChat("blue", directChat(a, b), b.card))
		}
	}
	first, err := a.ReceiveFrom(b.ID(), 0, 2)
	check(t, err)
	if len(first) != 2 || first[0].Seq != 1 || first[1].Seq != 2 || first[0].ID != ids[0] || first[1].ID != ids[1] {
		t.Fatal("cursor exposed cross-conversation traffic")
	}
	last, err := a.ReceiveFrom(b.ID(), first[1].Seq, 2)
	check(t, err)
	if len(last) != 1 || last[0].ID != ids[2] || last[0].Seq != 3 {
		t.Fatal("failed to resume after renewal")
	}
	check(t, a.Consume(ids[1]))
	f.now.Add(400)
	_, err = a.Sweep(100)
	check(t, err)
	check(t, a.Consume(ids[0]))
	a.restart(t)
	page, err := a.ReceiveFrom(b.ID(), 0, p.MaxPage)
	check(t, err)
	if len(page) != 1 || page[0].ID != ids[2] || page[0].Seq != 3 {
		t.Fatal("consumed entries remain")
	}
	_, err = a.ReceiveFrom(b.ID(), p.MaxRevision+1, 2)
	want(t, err, p.ErrInvalid)
	_, err = a.ReceiveFrom(b.ID(), 0, p.MaxPage+1)
	want(t, err, p.ErrInvalid)
	a.allow(t, b, Permissions{Receive: true, Import: true})
	_, err = a.ReceiveFrom(b.ID(), 0, 2)
	want(t, err, p.ErrAuth)
	_, err = a.Chat("blue")
	want(t, err, p.ErrAuth)
	_, err = a.RenewID("blue")
	want(t, err, p.ErrAuth)
	check(t, a.Unpair("red"))
	_, err = a.ReceiveFrom(c.ID(), 0, 2)
	want(t, err, p.ErrAuth)
}

func TestChatKeepsFullProtocolTextForTheHost(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	check(t, a.BindChat("blue", directChat(a, b), b.card))
	// A host can send more than the compact tool's 1024-byte input.
	// Truncation is a preview decision, never part of a saved receipt.
	text := strings.Repeat("a", p.MaxMessageBytes-len("蓝")) + "蓝"
	msg, err := b.self.Seal(a.card, p.Content{Text: text}, 300, f.clock())
	check(t, err)
	_, _, err = a.save(msg, "")
	check(t, err)
	a.restart(t)
	got, err := a.ReceiveFrom(b.ID(), 0, 1)
	check(t, err)
	if len(got) != 1 || got[0].Text != text {
		t.Fatal("received text changed before host preview")
	}
	_, err = b.self.Seal(a.card, p.Content{Text: text + "!"}, 300, f.clock())
	want(t, err, p.ErrInvalid)
}

func TestChatRelayRequiresContinuingConsentAndNoDirectPath(t *testing.T) {
	f := world()
	a, b, r := f.node(t), f.node(t), f.node(t)
	var err error
	ab := Chat{ID: b.ID(), Via: r.ID(), Scope: link.Loopback}
	ba := Chat{ID: a.ID(), Via: r.ID(), Scope: link.Loopback}
	a.allow(t, r, Permissions{Send: true})
	want(t, a.CheckChat("blue", ab), p.ErrAuth)
	a.allow(t, r, Permissions{Relay: true})
	b.allow(t, r, Permissions{Relay: true})
	want(t, a.BindChat("blue", ab, b.card), p.ErrAuth)
	a.card, err = a.PairCard(nil)
	check(t, err)
	b.card, err = b.PairCard(nil)
	check(t, err)
	check(t, a.BindChat("blue", ab, b.card))
	check(t, b.BindChat("green", ba, a.card))
	check(t, r.SetLane(Lane{a.ID(), b.ID(), f.now.Load() + 2*86400, 8, 1 << 20}))
	direct, err := a.self.Seal(b.card, p.Content{Text: "not direct"}, 300, f.clock())
	check(t, err)
	_, _, err = b.save(direct, "")
	want(t, err, p.ErrAuth)
	m := a.send(t, b)
	a.retry(t, m.ID, "stored")
	b.restart(t)
	if b.sync(t).Received != 1 {
		t.Fatal("chat relay did not poll")
	}
	a.retry(t, m.ID, "saved")
	in, err := b.ReceiveFrom(a.ID(), 0, 1)
	check(t, err)
	if len(in) != 1 || in[0].ID != m.ID {
		t.Fatal("did not receive relayed message")
	}
	check(t, b.Revoke(r.ID()))
	_, err = b.Chat("green")
	want(t, err, p.ErrAuth)
	check(t, b.Trust(r.ID(), Peer{Card: r.card, Allow: Permissions{Relay: true}}, true))
	_, err = b.ReceiveFrom(a.ID(), 0, 1)
	want(t, err, p.ErrAuth)
	check(t, b.Unpair("green"))
	if b.sync(t).Mailboxes != 0 {
		t.Fatal("unpaired contact still subscribed")
	}
}

func TestChatRelayOnlyQueueCannotMoveToNewDirectPath(t *testing.T) {
	f := world()
	a, b, relay := f.node(t), f.node(t), f.node(t)
	a.allow(t, relay, Permissions{Relay: true})
	_, err := a.PairCard(nil)
	check(t, err)
	remote, err := b.PairCard(nil)
	check(t, err)
	chat := Chat{ID: b.ID(), Via: relay.ID(), Scope: link.Loopback}
	check(t, a.BindChat("blue", chat, remote))
	queued := a.send(t, b)
	current, err := a.Peer(b.ID())
	check(t, err)
	current.Card, err = b.PairCard(b.card.Endpoints)
	check(t, err)
	check(t, a.Trust(b.ID(), current, false))
	a.retry(t, queued.ID, "blocked")
	if f.calls.Load() != 0 {
		t.Fatal("old queue tried the new path")
	}
	_, err = a.Chat("blue")
	want(t, err, p.ErrAuth)
}

func TestChatAtomicFailureAndConcurrentBinding(t *testing.T) {
	f := world()
	a, b, c, r := f.node(t), f.node(t), f.node(t), f.node(t)
	a.allow(t, r, Permissions{Relay: true})
	_, err := a.PairCard(nil)
	check(t, err)
	remote, err := b.PairCard(nil)
	check(t, err)
	// Simulate a failed subscription write after the contact was written.
	check(t, a.db.Update(func(tx *s.Tx) error {
		return s.Put(tx, "poll", tx.Blind("poll", r.ID()), "invalid poll state")
	}))
	want(t, a.BindChat("blue", Chat{ID: b.ID(), Scope: link.Loopback, Via: r.ID()}, remote), p.ErrCorrupt)
	_, err = a.Peer(b.ID())
	want(t, err, p.ErrAuth)
	_, err = a.Chat("blue")
	want(t, err, p.ErrMissing)
	_, err = a.PairCard(a.card.Endpoints)
	check(t, err)
	b.card, err = b.PairCard(b.card.Endpoints)
	check(t, err)
	var group sync.WaitGroup
	var results [2]error
	for _, candidate := range []*endpoint{b, c} {
		check(t, a.CheckChat("blue", directChat(a, candidate)))
	}
	for i, candidate := range []*endpoint{b, c} {
		group.Go(func() { results[i] = a.BindChat("blue", directChat(a, candidate), candidate.card) })
	}
	group.Wait()
	if !(results[0] == nil && results[1] == p.ErrConflict || results[1] == nil && results[0] == p.ErrConflict) {
		t.Fatalf("inconsistent concurrent pair %v", results)
	}
}
