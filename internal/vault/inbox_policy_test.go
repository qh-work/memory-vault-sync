package vault

import (
	"reflect"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func assertWithheld(t *testing.T, got Delivery, cursor uint64) {
	t.Helper()
	if !reflect.DeepEqual(got, Delivery{Seq: cursor}) {
		t.Fatal("withheld slot exposed metadata or changed its cursor")
	}
}

func TestReceiveActiveRevocationAndRestore(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	pair(t, b, a)
	peer, err := a.Peer(b.ID())
	check(t, err)
	old := b.send(t, a, b.note(t, "synthetic attachment"))
	b.retry(t, old.ID, "saved")
	page, err := a.ReceiveActive(0, 1)
	check(t, err)
	if len(page) != 1 || page[0].ID != old.ID || len(page[0].Records) != 1 {
		t.Fatal("current mail missing")
	}
	hidden := func() {
		t.Helper()
		page, err := a.ReceiveActive(0, 1)
		check(t, err)
		if len(page) != 1 {
			t.Fatal("withheld mail disappeared from the cursor")
		}
		assertWithheld(t, page[0], 1)
	}
	check(t, a.Revoke(b.ID()))
	hidden()
	check(t, a.Trust(b.ID(), peer, true))
	a.restart(t)
	hidden()
	next := b.send(t, a)
	b.retry(t, next.ID, "saved")
	hidden()
	page, err = a.ReceiveActive(1, 1)
	check(t, err)
	if len(page) != 1 || page[0].ID != next.ID || page[0].Seq != 2 {
		t.Fatal("old mail blocked new traffic under the new grant")
	}
	a.allow(t, b, Permissions{Send: true})
	a.allow(t, b, peer.Allow)
	page, err = a.ReceiveActive(0, 2)
	check(t, err)
	if len(page) != 2 {
		t.Fatal("expected two slots")
	}
	assertWithheld(t, page[0], 1)
	assertWithheld(t, page[1], 2)
	history, err := a.Receive(0, 2)
	check(t, err)
	if len(history) != 2 || history[0].ID != old.ID || history[1].ID != next.ID {
		t.Fatal("operator history changed")
	}
}

func TestReceiveActiveChatExpiryAndCursor(t *testing.T) {
	f := world()
	a, b, other := f.node(t), f.node(t), f.node(t)
	check(t, a.BindChat("blue", directChat(a, b), b.card))
	a.allow(t, other, Permissions{Receive: true})
	deliver := func(sender *endpoint, ttl int64) string {
		t.Helper()
		packet, err := sender.self.Seal(a.card, p.Content{Text: "synthetic mail"}, ttl, f.clock())
		check(t, err)
		_, _, err = a.save(packet, "")
		check(t, err)
		return packet.ID()
	}
	deliver(other, 600)
	expired := deliver(b, 60)
	deliver(other, 600)
	live := deliver(b, 600)
	f.now.Add(60)
	verify := func() {
		t.Helper()
		page, err := a.ReceiveActiveFrom(b.ID(), 0, 2)
		check(t, err)
		if len(page) != 2 || page[1].Seq != 2 || page[1].ID != live {
			t.Fatal("chat cursor exposed global traffic or blocked live mail")
		}
		assertWithheld(t, page[0], 1)
		global, err := a.ReceiveActive(1, 3)
		check(t, err)
		if len(global) != 3 || global[2].Seq != 4 || global[2].ID != live {
			t.Fatal("global cursor lost active chat mail")
		}
		assertWithheld(t, global[0], 2)
	}
	verify()
	_, err := a.Sweep(16)
	check(t, err)
	a.restart(t)
	verify()
	history, err := a.ReceiveFrom(b.ID(), 0, 1)
	check(t, err)
	if len(history) != 1 || history[0].ID != expired {
		t.Fatal("operator lost expired chat mail")
	}
	f.now.Add(-1)
	_, err = a.ReceiveActive(0, 1)
	want(t, err, p.ErrExpired)
	_, err = a.ReceiveActiveFrom(b.ID(), 1, 1)
	want(t, err, p.ErrExpired)
	f.now.Add(1)
	check(t, a.Consume(expired))
	page, err := a.ReceiveActiveFrom(b.ID(), 0, 1)
	check(t, err)
	if len(page) != 1 || page[0].Seq != 2 || page[0].ID != live {
		t.Fatal("consumed slot was retained or renumbered")
	}
}

func TestReceiveActiveChatRelayRegrant(t *testing.T) {
	a, b, _, relay := sharedChatMailbox(t)
	packet, err := b.self.Seal(a.card, p.Content{Text: "relay mail"}, 600, a.f.clock())
	check(t, err)
	_, _, err = a.save(packet, relay.ID())
	check(t, err)
	check(t, a.Revoke(relay.ID()))
	check(t, a.Trust(relay.ID(), Peer{Card: relay.card, Allow: Permissions{Relay: true}}, true))
	_, err = a.ReceiveActiveFrom(b.ID(), 0, 1)
	want(t, err, p.ErrAuth)
	page, err := a.ReceiveActive(0, 1)
	check(t, err)
	if len(page) != 1 {
		t.Fatal("global view lost a withheld slot")
	}
	assertWithheld(t, page[0], 1)
}

func TestReceiveActiveChatSlotBinding(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	check(t, a.BindChat("blue", directChat(a, b), b.card))
	for range 2 {
		packet, err := b.self.Seal(a.card, p.Content{Text: "chat"}, 600, f.clock())
		check(t, err)
		_, _, err = a.save(packet, "")
		check(t, err)
	}
	// A stale chat index must neither duplicate slot 2 in the private
	// view nor make slot 1 eligible through the all-contacts view.
	check(t, a.db.Update(func(tx *s.Tx) error {
		key := tx.Blind("chatInbox", b.ID()) + s.Number(1)
		return s.Put(tx, "chatInbox", key, uint64(2))
	}))
	chat, err := a.ReceiveActiveFrom(b.ID(), 0, 2)
	check(t, err)
	global, err := a.ReceiveActive(0, 2)
	check(t, err)
	for _, page := range [][]Delivery{chat, global} {
		if len(page) != 2 || page[1].Seq != 2 || page[1].Text != "chat" {
			t.Fatal("mismatched index blocked a separate valid slot")
		}
		assertWithheld(t, page[0], 1)
	}
}

func TestReceiveActiveCardRenewalWithoutGrantChange(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	check(t, a.BindChat("blue", directChat(a, b), b.card))
	f.now.Store(b.card.Expires - 30)
	// The packet remains within its delivery window as the sender's card
	// expires. Neither view for the model may bypass the current card check.
	content := p.Content{Text: "sample", Work: &p.Work{V: 1, Kind: "notice"}}
	packet, err := b.self.Seal(a.card, content, 600, f.clock())
	check(t, err)
	_, _, err = a.save(packet, "")
	check(t, err)
	f.now.Add(30)
	_, err = a.ReceiveActiveFrom(b.ID(), 0, 1)
	want(t, err, p.ErrExpired)
	page, err := a.ReceiveActive(0, 1)
	check(t, err)
	if len(page) != 1 {
		t.Fatal("missing expired contact slot")
	}
	assertWithheld(t, page[0], 1)
	a.card, err = a.PairCard(a.card.Endpoints)
	check(t, err)
	b.card, err = b.PairCard(b.card.Endpoints)
	check(t, err)
	check(t, a.BindChat("blue", directChat(a, b), b.card))
	page, err = a.ReceiveActiveFrom(b.ID(), 0, 1)
	check(t, err)
	if len(page) != 1 || page[0].ID != packet.ID() || !reflect.DeepEqual(page[0].Content, content) {
		t.Fatal("same-grant renewal lost live mail")
	}
}

func TestReceiveActiveSeenBindingAndBounds(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	pair(t, b, a)
	_, err := a.ReceiveActiveFrom("", 0, 1)
	want(t, err, p.ErrInvalid)
	_, err = a.ReceiveActiveFrom(b.ID(), 0, 1)
	want(t, err, p.ErrAuth)
	_, err = a.ReceiveActive(p.MaxRevision+1, 1)
	want(t, err, p.ErrInvalid)
	_, err = a.ReceiveActive(0, 0)
	want(t, err, p.ErrInvalid)
	_, err = a.ReceiveActiveFrom(b.ID(), 0, p.MaxPage+1)
	want(t, err, p.ErrInvalid)
	var ids []string
	for range 4 {
		job := b.send(t, a)
		b.retry(t, job.ID, "saved")
		ids = append(ids, job.ID)
	}
	// Simulate a partial recovery with missing or mismatched replay markers.
	check(t, a.db.Update(func(tx *s.Tx) error {
		for i, change := range []func(*savedMessage){
			func(m *savedMessage) { m.Seq++ },
			func(m *savedMessage) { m.Receipt.To = b.ID() },
		} {
			key := tx.Blind("seen", ids[i])
			m, err := s.MustGet[savedMessage](tx, "seen", key)
			if err != nil {
				return err
			}
			change(&m)
			if err := s.Put(tx, "seen", key, m); err != nil {
				return err
			}
		}
		return tx.Delete("seen", tx.Blind("seen", ids[2]))
	}))
	page, err := a.ReceiveActive(0, 4)
	check(t, err)
	if len(page) != 4 || page[3].ID != ids[3] {
		t.Fatal("invalid historical rows blocked live mail")
	}
	for i := range 3 {
		assertWithheld(t, page[i], uint64(i+1))
	}
}
