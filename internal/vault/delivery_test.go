package vault

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func TestDropSavedReplyRestartAndConsume(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	pair(t, a, b)
	evidence := a.note(t, "private synthetic memory")
	input := Post{Request: "same-message", To: b.ID(), Text: "chat is temporary", Memories: []string{evidence}}
	queued, err := a.Send(input)
	check(t, err)
	if queued.State != "queued" || f.calls.Load() != 0 {
		t.Fatal("send waited for network")
	}
	var original []byte
	a.network = transportFunc(func(ctx context.Context, c p.Card, r p.Request) (p.Response, error) {
		original, _ = p.Encode(r.Packet)
		response, err := a.call(ctx, c, r)
		if err != nil || response.Receipt == nil {
			t.Fatal("missing real receipt")
		}
		return p.Response{}, p.ErrOffline
	})
	a.retry(t, queued.ID, "queued")
	if a.status(t).Pending != 1 || b.status(t).Inbox != 1 || b.status(t).Memories != 0 {
		t.Fatal("durability boundary")
	}
	check(t, b.Accept(queued.ID, []string{evidence}))
	check(t, b.Accept(queued.ID, []string{evidence}))
	check(t, b.Consume(queued.ID))
	a.restart(t)
	b.restart(t)
	duplicate, err := a.Send(input)
	check(t, err)
	if duplicate.ID != queued.ID {
		t.Fatal("request changed")
	}
	input.Text = "other text"
	_, err = a.Send(input)
	want(t, err, p.ErrConflict)
	a.network = transportFunc(func(ctx context.Context, c p.Card, r p.Request) (p.Response, error) {
		raw, _ := p.Encode(r.Packet)
		if !bytes.Equal(raw, original) {
			t.Fatal("packet regenerated")
		}
		return a.call(ctx, c, r)
	})
	result := a.retry(t, queued.ID, "saved")
	if result.Receipt == nil || a.status(t).Pending != 0 || b.status(t).Inbox != 0 || b.status(t).Memories != 1 {
		t.Fatal("reply replay duplicated effects")
	}
	calls := f.calls.Load()
	a.retry(t, queued.ID, "saved")
	if f.calls.Load() != calls {
		t.Fatal("terminal retry called network")
	}
	hits, err := b.Recall("chat", 4)
	check(t, err)
	if len(hits.Hits) > 0 {
		t.Fatal("chat became memory")
	}
}

func TestExactSubsetImportNoForwarding(t *testing.T) {
	f := world()
	a, b, c := f.node(t), f.node(t), f.node(t)
	pair(t, a, b)
	pair(t, b, c)
	one, two := a.note(t, "selected original"), a.note(t, "other original")
	m := a.send(t, b, one, two)
	a.retry(t, m.ID, "saved")
	want(t, b.Accept(m.ID, []string{one, p.RandomID()}), p.ErrMissing)
	if b.status(t).Memories != 0 {
		t.Fatal("non-atomic approval")
	}
	check(t, b.Accept(m.ID, []string{one}))
	_, err := b.Inspect(two)
	want(t, err, p.ErrMissing)
	_, err = b.Send(Post{Request: "resharing", To: c.ID(), Memories: []string{one}})
	want(t, err, p.ErrAuth)
	check(t, b.Revoke(a.ID()))
	want(t, b.Accept(m.ID, []string{two}), p.ErrAuth)
}
func TestRevocationAndConsentEpoch(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	_, err := a.Send(Post{Request: "unlisted", To: b.ID(), Text: "test"})
	want(t, err, p.ErrAuth)
	a.allow(t, b, Permissions{Send: true})
	rec := a.note(t, "not shareable")
	_, err = a.Send(Post{Request: "no-attachments", To: b.ID(), Memories: []string{rec}})
	want(t, err, p.ErrAuth)
	queued := a.send(t, b)
	a.retry(t, queued.ID, "queued")
	if b.status(t).Inbox != 0 {
		t.Fatal("unapproved peer")
	}
	check(t, a.Revoke(b.ID()))
	a.restart(t)
	peer := Peer{Card: b.card, Allow: Permissions{Send: true}}
	want(t, a.Trust(b.ID(), peer, false), p.ErrAuth)
	check(t, a.Trust(b.ID(), peer, true))
	b.allow(t, a, Permissions{Receive: true})
	count := f.calls.Load()
	a.retry(t, queued.ID, "blocked")
	if f.calls.Load() != count {
		t.Fatal("stale consent used")
	}
	newMsg := a.send(t, b)
	a.retry(t, newMsg.ID, "saved")
	newer, err := b.Card([]string{"127.0.0.1:6500"})
	check(t, err)
	peer.Card = newer
	check(t, a.Trust(b.ID(), peer, false))
	peer.Card = b.card
	want(t, a.Trust(b.ID(), peer, false), p.ErrConflict)
	want(t, a.Trust(a.ID(), peer, false), p.ErrAuth)
}
func TestCounterfeitReceiptAndWrongTransportIdentity(t *testing.T) {
	f := world()
	a, b, c := f.node(t), f.node(t), f.node(t)
	pair(t, a, b)
	m := a.send(t, b)
	a.network = transportFunc(func(ctx context.Context, card p.Card, r p.Request) (p.Response, error) {
		if _, err := b.Handle(c.ID(), r); err != p.ErrAuth {
			t.Fatal("spoofed TLS peer")
		}
		fake := *r.Packet
		fake.To = c.ID()
		receipt, _ := c.self.Receipt(fake, f.now.Load())
		receipt.To = b.ID()
		return p.Response{Receipt: &receipt}, nil
	})
	result := a.retry(t, m.ID, "queued")
	if result.Receipt != nil || b.status(t).Inbox != 0 {
		t.Fatal("forged delivery")
	}
	if _, err := b.Handle(a.ID(), p.Request{Op: "recall"}); err == nil {
		t.Fatal("remote read")
	}
}

func TestRelayOfflineRestartAndReplicaFailure(t *testing.T) {
	f := world()
	a, b, r1, r2 := f.node(t), f.node(t), f.node(t), f.node(t)
	pair(t, a, b, r1, r2)
	b.offline.Store(true)
	id := a.note(t, "ultraviolet synthetic shared evidence")
	m := a.send(t, b, id)
	got := a.retry(t, m.ID, "stored")
	if !slices.Equal(got.Copies, []string{r1.ID(), r2.ID()}) || got.Receipt != nil || b.status(t).Inbox != 0 {
		t.Fatal("copies misreported")
	}
	if r1.status(t).RelayEntries != 1 || r2.status(t).RelayEntries != 1 {
		t.Fatal("replication")
	}
	for _, e := range []*endpoint{a, b, r1, r2} {
		e.restart(t)
		raw, err := os.ReadFile(e.path)
		check(t, err)
		for _, marker := range []string{a.ID(), b.ID(), m.ID, id, "ultraviolet", "synthetic inbox note"} {
			if bytes.Contains(raw, []byte(marker)) {
				t.Fatal("plaintext in storage")
			}
		}
	}
	r1.offline.Store(true)
	report := b.sync(t)
	if report.Failures != 1 || report.Received != 1 {
		t.Fatalf("unexpected mail %+v", report)
	}
	if r2.status(t).RelayBytes != 1024+p.SignatureSize {
		t.Fatal("body retained after ack")
	}
	if b.status(t).Memories != 0 {
		t.Fatal("automatic import")
	}
	check(t, b.Accept(m.ID, []string{id}))
	got = a.retry(t, m.ID, "saved")
	if got.Receipt == nil || got.Receipt.To != b.ID() {
		t.Fatal("no recipient proof")
	}
	r1.offline.Store(false)
	report = b.sync(t)
	if report.Duplicates != 1 || report.Received != 0 || b.status(t).Inbox != 1 {
		t.Fatalf("duplicate from replica %+v", report)
	}
	hits, err := b.Recall("ultraviolet", 1)
	check(t, err)
	if len(hits.Hits) != 1 || hits.Hits[0].Record.ID != id {
		t.Fatal("replica recovery")
	}
}
func TestRelayLostPutAndConfirmation(t *testing.T) {
	f := world()
	a, b, r := f.node(t), f.node(t), f.node(t)
	pair(t, a, b, r)
	b.offline.Store(true)
	m := a.send(t, b)
	drop := func(src *endpoint, op string) transportFunc {
		return func(ctx context.Context, c p.Card, q p.Request) (p.Response, error) {
			reply, err := src.call(ctx, c, q)
			if q.Op == op {
				return p.Response{}, p.ErrOffline
			}
			return reply, err
		}
	}
	a.network = drop(a, "put")
	a.retry(t, m.ID, "queued")
	before := r.status(t)
	a.restart(t)
	r.restart(t)
	a.retry(t, m.ID, "stored")
	if before.RelayEntries != 1 || r.status(t).RelayBytes != before.RelayBytes {
		t.Fatal("duplicate put charged twice")
	}
	b.network = drop(b, "confirm")
	result := b.sync(t)
	if result.Received != 1 || result.Failures != 1 {
		t.Fatal("unexpected confirmation failure")
	}
	r.restart(t)
	a.restart(t)
	saved := a.retry(t, m.ID, "saved")
	if saved.Receipt == nil {
		t.Fatal("lost receipt")
	}
}

func TestRelayDeliveryAcrossKeyRotation(t *testing.T) {
	f := world()
	const week = 7 * 24 * 3600
	boundary := (f.now.Load()/week + 1) * week
	f.now.Store(boundary - 120)
	a, b, r := f.node(t), f.node(t), f.node(t)
	pair(t, a, b, r)
	b.offline.Store(true) // The recipient only dials out to the relay.
	queue := func(text string) string {
		t.Helper()
		msg, err := a.Send(Post{Request: p.RandomID(), To: b.ID(), Text: text, TTL: p.MaxTTL})
		check(t, err)
		a.retry(t, msg.ID, "stored")
		return msg.ID
	}
	receive := func(id string) {
		t.Helper()
		r.restart(t)
		b.restart(t)
		if report := b.sync(t); report.Received != 1 || report.Failures != 0 {
			t.Fatalf("mail lost during key rotation: %+v", report)
		}
		a.retry(t, id, "saved")
	}

	before := queue("previous window")
	f.now.Store(boundary + 120)
	receive(before)
	// The sender keeps the original card while the recipient sleeps for a
	// week. Only the older packet's key and receipt may be retired now.
	after := queue("current window")
	f.now.Store(boundary + week)
	for _, node := range []*endpoint{b, r} {
		n, err := node.Sweep(8)
		check(t, err)
		if n != 1 {
			t.Fatalf("swept %d messages, want 1", n)
		}
	}
	if r.status(t).RelayEntries != 1 {
		t.Fatal("live relay packet removed")
	}
	receive(after)
	if st := b.status(t); st.Inbox != 2 {
		t.Fatal("key retirement affected unread mail")
	}
}

func TestRelayIsolationAndAtomicCapacity(t *testing.T) {
	f := world()
	a, b, r, c := f.node(t), f.node(t), f.node(t), f.node(t)
	pair(t, a, b, r)
	check(t, r.SetLane(Lane{a.ID(), b.ID(), f.now.Load() + 7200, 3, 65536}))
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for range 16 {
		wg.Go(func() {
			pkt, err := a.self.Seal(b.card, p.Content{Text: "hello"}, 3600, f.clock())
			if err != nil {
				t.Error(err)
				return
			}
			_, err = r.Handle(a.ID(), p.Request{Op: "put", Packet: &pkt})
			if err == nil {
				accepted.Add(1)
			} else if err != p.ErrCapacity {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	st := r.status(t)
	if accepted.Load() != 3 || st.RelayEntries != 3 {
		t.Fatal("quota overspend")
	}
	r.restart(t)
	other, err := r.Handle(c.ID(), p.Request{Op: "fetch"})
	check(t, err)
	if len(other.Items) != 0 || other.After != 0 || other.Through != 0 {
		t.Fatal("leaked mailbox")
	}
	_, err = r.Handle(c.ID(), p.Request{Op: "fetch", Peer: b.ID()})
	want(t, err, p.ErrInvalid)
	reply, err := r.Handle(b.ID(), p.Request{Op: "fetch"})
	check(t, err)
	if len(reply.Items) != 3 {
		t.Fatal("missing items")
	}
	var charged int64
	for _, item := range reply.Items {
		charged += int64(1024 + len(item.Packet.Signature) + len(item.Packet.Cipher))
	}
	if st.RelayBytes != charged || r.status(t).RelayBytes != charged {
		t.Fatal("incorrect charge for queued packets")
	}
	first := reply.Items[0].Packet
	_, err = r.Handle(c.ID(), p.Request{Op: "put", Packet: &first})
	want(t, err, p.ErrAuth)
	receipt, err := b.self.Receipt(first, f.now.Load())
	check(t, err)
	_, err = r.Handle(c.ID(), p.Request{Op: "confirm", Receipt: &receipt})
	want(t, err, p.ErrAuth)
	_, err = r.Handle(b.ID(), p.Request{Op: "confirm", Receipt: &receipt})
	check(t, err)
	_, err = r.Handle(b.ID(), p.Request{Op: "confirm", Receipt: &receipt})
	check(t, err)
	check(t, r.SetLane(Lane{From: a.ID(), To: b.ID()}))
	reply, err = r.Handle(b.ID(), p.Request{Op: "fetch"})
	check(t, err)
	if len(reply.Items) != 0 {
		t.Fatal("released revoked lane")
	}
	check(t, r.SetLane(Lane{a.ID(), b.ID(), f.now.Load() + 7200, 3, 65536}))
	reply, err = r.Handle(b.ID(), p.Request{Op: "fetch"})
	check(t, err)
	if len(reply.Items) != 0 {
		t.Fatal("reopening released an old message")
	}
	f.now.Add(3600)
	n, err := r.Sweep(2)
	check(t, err)
	if n != 2 || r.status(t).RelayEntries != 1 {
		t.Fatal("sweep not bounded")
	}
	_, err = r.Sweep(2)
	check(t, err)
	if r.status(t).RelayBytes != 0 || r.status(t).RelayEntries != 0 {
		t.Fatal("capacity leaked")
	}
}

func TestRelayByteQuotaAcrossConfirmationAndExpiry(t *testing.T) {
	f := world()
	a, b, c, r := f.node(t), f.node(t), f.node(t), f.node(t)
	seal := func(src *endpoint, text string, ttl int64) p.Packet {
		t.Helper()
		packet, err := src.self.Seal(b.card, p.Content{Text: text}, ttl, f.clock())
		check(t, err)
		return packet
	}
	cost := func(packet p.Packet) int64 {
		return int64(1024 + len(packet.Signature) + len(packet.Cipher))
	}
	grant := func(from string, size int64) {
		t.Helper()
		check(t, r.SetLane(Lane{from, b.ID(), f.now.Load() + 3600, 4, size}))
	}
	usage := func(items, size int64) {
		t.Helper()
		st := r.status(t)
		if st.RelayEntries != items || st.RelayBytes != size {
			t.Fatalf("charged %d items and %d bytes, want %d and %d", st.RelayEntries, st.RelayBytes, items, size)
		}
	}

	want(t, r.SetLane(Lane{a.ID(), b.ID(), f.now.Load() + 3600, 1, relaySlotBytes + p.MinCiphertext - 1}), p.ErrInvalid)
	first := seal(a, strings.Repeat("x", 1024), 60)
	next := seal(a, strings.Repeat("x", 2048), 120)
	other := seal(c, "other", 180)
	receipt, err := b.self.Receipt(first, f.now.Load())
	check(t, err)
	retained := int64(1024 + len(receipt.Signature))
	grant(a.ID(), cost(first)-1)
	_, err = r.put(a.ID(), first)
	want(t, err, p.ErrCapacity)
	usage(0, 0)
	grant(a.ID(), cost(first))
	_, err = r.put(a.ID(), first)
	check(t, err)
	grant(c.ID(), cost(other))
	_, err = r.put(c.ID(), other)
	check(t, err)
	usage(2, cost(first)+cost(other))

	check(t, r.confirm(b.ID(), receipt))
	r.restart(t)
	check(t, r.confirm(b.ID(), receipt))
	reply, err := r.put(a.ID(), first)
	check(t, err)
	if reply.Receipt == nil || !bytes.Equal(reply.Receipt.Signature, receipt.Signature) {
		t.Fatal("lost saved receipt")
	}
	usage(2, retained+cost(other))
	grant(a.ID(), retained+cost(next)-1)
	_, err = r.put(a.ID(), next)
	want(t, err, p.ErrCapacity)
	usage(2, retained+cost(other))
	grant(a.ID(), retained+cost(next))
	_, err = r.put(a.ID(), next)
	check(t, err)
	r.restart(t)
	usage(3, retained+cost(next)+cost(other))

	for i, remaining := range []int64{cost(next) + cost(other), cost(other), 0} {
		f.now.Add(60)
		n, err := r.Sweep(1)
		check(t, err)
		if n != 1 {
			t.Fatal("missing expiry")
		}
		usage(int64(2-i), remaining)
	}
	// Reuse exactly the reclaimed lane capacity after another restart.
	r.restart(t)
	again := seal(a, "again", 60)
	grant(a.ID(), cost(again))
	_, err = r.put(a.ID(), again)
	check(t, err)
	usage(1, cost(again))
}

func TestRelayGlobalByteQuota(t *testing.T) {
	f := world()
	a, b, r := f.node(t), f.node(t), f.node(t)
	pair(t, a, b, r)
	packet, err := a.self.Seal(b.card, p.Content{Text: "last slot"}, 60, f.clock())
	check(t, err)
	// Simulate other lanes occupying the relay without writing 512 MiB.
	const limit = 512 << 20
	used := limit - int64(1024+len(packet.Cipher)+len(packet.Signature))
	check(t, r.db.Update(func(tx *s.Tx) error {
		return tx.Adjust("relaybytes", used+1, limit)
	}))
	_, err = r.put(a.ID(), packet)
	want(t, err, p.ErrCapacity)
	if st := r.status(t); st.RelayBytes != used+1 || st.RelayEntries != 0 {
		t.Fatal("failed admission changed global usage")
	}
	check(t, r.db.Update(func(tx *s.Tx) error {
		return tx.Adjust("relaybytes", -1, limit)
	}))
	_, err = r.put(a.ID(), packet)
	check(t, err)
	if st := r.status(t); st.RelayBytes != limit || st.RelayEntries != 1 {
		t.Fatal("incorrect charge at global quota")
	}
}

func TestExpiryBackoffAndRollback(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	pair(t, a, b)
	b.offline.Store(true)
	m, err := a.Send(Post{Request: "minimum-lifetime", To: b.ID(), Text: "hello", TTL: 60})
	check(t, err)
	if a.sync(t).Pending != 1 || a.sync(t).Attempted != 0 {
		t.Fatal("unbounded retry")
	}
	a.restart(t)
	if a.sync(t).Attempted != 0 {
		t.Fatal("restart reset backoff")
	}
	f.now.Add(60)
	a.retry(t, m.ID, "expired_unconfirmed")
	pkt, err := a.self.Seal(b.card, p.Content{Text: "expires"}, 60, f.clock())
	check(t, err)
	_, _, err = b.save(pkt, "")
	check(t, err)
	check(t, b.Consume(pkt.ID()))
	f.now.Add(60)
	count, err := b.Sweep(16)
	check(t, err)
	if count != 1 {
		t.Fatal("not reclaimed")
	}
	b.restart(t)
	f.now.Add(-30)
	_, _, err = b.save(pkt, "")
	want(t, err, p.ErrExpired)
}

func TestOfflineBacklogDoesNotStarveAnotherPeer(t *testing.T) {
	f := world()
	a, b, c := f.node(t), f.node(t), f.node(t)
	pair(t, a, b)
	pair(t, a, c)
	b.offline.Store(true)
	for range 80 {
		a.send(t, b)
	}
	f.now.Add(1)
	target := a.send(t, c)
	first, err := a.Sync(t.Context(), 1)
	check(t, err)
	if first.Pending != 1 {
		t.Fatal("unexpected first destination")
	}
	a.restart(t)
	second, err := a.Sync(t.Context(), 1)
	check(t, err)
	if second.Saved != 1 {
		t.Fatal("peer starvation across restart")
	}
	result, err := a.Progress(target.ID)
	check(t, err)
	if result.State != "saved" {
		t.Fatal("wrong receipt")
	}
	f.now.Add(2)
	b.offline.Store(false)
	for range 3 {
		a.sync(t)
	}
	if a.status(t).Pending != 0 || b.status(t).Inbox != 80 {
		t.Fatal("lost job")
	}
}

func TestRendezvousPlacementAndRebalance(t *testing.T) {
	pool := []string{"a", "b", "c", "d", "e", "f"}
	chosen := map[string]int{}
	moves := 0
	for n := range 2048 {
		key := fmt.Sprint(n)
		before := placement(key, pool[:5], 2)
		after := placement(key, pool, 2)
		if !slices.Equal(before, after) {
			moves++
		}
		if len(after) != 2 || after[0] == after[1] || !slices.Equal(after, placement(key, pool, 2)) {
			t.Fatal("unstable placement")
		}
		for _, id := range after {
			chosen[id]++
		}
	}
	if moves < 500 || moves > 840 {
		t.Fatal("global reshuffle", moves)
	}
	for _, id := range pool {
		if chosen[id] < 500 || chosen[id] > 840 {
			t.Fatal("load concentration")
		}
	}
}
