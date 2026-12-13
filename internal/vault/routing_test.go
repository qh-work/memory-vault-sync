package vault

import (
	"context"
	"testing"

	"github.com/qh-work/memory-vault-sync/internal/overlay"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestDiscoveryViaDisjointSeeds(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	left, right, mid := f.node(t), f.node(t), f.node(t)
	a.allow(t, left, Permissions{Router: true})
	b.allow(t, right, Permissions{Router: true})
	left.allow(t, mid, Permissions{Router: true, Introduce: true})
	right.allow(t, mid, Permissions{Router: true, Introduce: true})
	// Neither endpoint holds the other's card or the shared directory's address.
	published, err := b.Announce(t.Context(), 3, 1)
	check(t, err)
	if published.Published != 2 || !published.Incomplete {
		t.Fatal("insufficient replicas misreported")
	}
	right.offline.Store(true)
	mid.restart(t)
	b.offline.Store(true)
	found, err := a.Locate(t.Context(), b.ID(), 1)
	check(t, err)
	if found.Queried != 2 || found.Found == nil || found.Found.ID != b.ID() {
		t.Fatal("multi-hop lookup failed")
	}
	_, err = a.Send(Post{Request: "without-grant", To: b.ID(), Text: "message"})
	want(t, err, p.ErrAuth)
	if _, err := left.Handle(a.ID(), p.Request{Op: "publish", Card: &b.card}); err != p.ErrAuth {
		t.Fatal("published another peer card")
	}
	b.offline.Store(false)
	check(t, a.Trust(b.ID(), Peer{Card: *found.Found, Allow: Permissions{Send: true}}, false))
	b.allow(t, a, Permissions{Receive: true})
	a.retry(t, a.send(t, b).ID, "saved")
	want(t, a.Revoke(mid.ID()), p.ErrMissing) // lookup never enrolls a router
}
func TestRoutesCannotBypassRevocationOrExposePrivatePeers(t *testing.T) {
	f := world()
	a, b, seed, hidden := f.node(t), f.node(t), f.node(t), f.node(t)
	a.allow(t, seed, Permissions{Router: true})
	seed.allow(t, hidden, Permissions{Router: true})
	a.allow(t, hidden, Permissions{Router: true})
	check(t, a.Revoke(hidden.ID()))
	_, err := hidden.Handle(b.ID(), p.Request{Op: "publish", Card: &b.card})
	check(t, err)
	reply, err := seed.find(b.ID())
	check(t, err)
	if len(reply.Closer) != 0 {
		t.Fatal("private route exposed")
	}
	seed.allow(t, hidden, Permissions{Router: true, Introduce: true})
	result, err := a.Locate(t.Context(), b.ID(), 1)
	check(t, err)
	if result.Found != nil || !result.Incomplete || result.Queried != 1 {
		t.Fatal("revoked next hop used")
	}
}
func TestDirectoryRevisionLimitAndExpiry(t *testing.T) {
	f := world()
	a, b, r := f.node(t), f.node(t), f.node(t)
	r.directoryLimit = 1
	check(t, r.publish(a.ID(), a.card))
	check(t, r.publish(a.ID(), a.card))
	newer, err := a.Card([]string{"127.0.0.1:3101"})
	check(t, err)
	check(t, r.publish(a.ID(), newer))
	want(t, r.publish(a.ID(), a.card), p.ErrConflict)
	want(t, r.publish(b.ID(), b.card), p.ErrCapacity)
	if r.status(t).PublishedCards != 1 {
		t.Fatal("duplicate publication")
	}
	f.now.Add(p.MaxCardTTL)
	found, err := r.find(a.ID())
	check(t, err)
	if found.Found != nil {
		t.Fatal("expired card")
	}
	n, err := r.Sweep(4)
	check(t, err)
	if n != 1 || r.status(t).PublishedCards != 0 {
		t.Fatal("leaked card")
	}
	r.directoryLimit = 0
	_, err = r.find(a.ID())
	want(t, err, p.ErrAuth)
}
func TestBoundedLookupAndTamper(t *testing.T) {
	f := world()
	a, seed, b := f.node(t), f.node(t), f.node(t)
	a.allow(t, seed, Permissions{Router: true})
	fake := b.card
	fake.Revision++
	a.network = transportFunc(func(ctx context.Context, c p.Card, q p.Request) (p.Response, error) {
		id, err := p.NewIdentity([]byte(p.RandomID()[:32]))
		if err != nil {
			return p.Response{}, err
		}
		next, err := id.Card([]string{"127.0.0.1:7010"}, 1, f.clock())
		if err != nil {
			return p.Response{}, err
		}
		return p.Response{Found: &fake, Closer: []p.Card{next, next, seed.card}}, nil
	})
	found, err := a.Locate(t.Context(), b.ID(), 1)
	check(t, err)
	if found.Found != nil || found.Queried > overlay.MaxQueries || found.Queried < bucketSize || !found.Incomplete {
		t.Fatal("bad discovery bounds")
	}
}

func TestPositionFallbackDoesNotMultiplyTheWorkLimit(t *testing.T) {
	f := world()
	a, b, seed := f.node(t), f.node(t), f.node(t)
	a.allow(t, seed, Permissions{Router: true})
	b.allow(t, seed, Permissions{Router: true})
	groups := make([][]*endpoint, 3)
	for i := range groups {
		for range 4 {
			groups[i] = append(groups[i], f.node(t))
		}
	}
	// Independent neighbourhoods, with one bootstrap that serves only hints.
	for _, client := range []*endpoint{a, b} {
		client.network = transportFunc(func(ctx context.Context, card p.Card, q p.Request) (p.Response, error) {
			if card.ID != seed.ID() {
				return client.call(ctx, card, q)
			}
			if q.Op != "find" {
				return p.Response{}, p.ErrCapacity
			}
			var hints []p.Card
			for _, other := range groups[q.Position] {
				hints = append(hints, other.card)
			}
			return p.Response{Closer: hints}, nil
		})
	}
	pub, err := b.Announce(t.Context(), 5, 3)
	check(t, err)
	if pub.Published != 5 || pub.Queried > overlay.MaxQueries || pub.Positions != 3 {
		t.Fatalf("bad publication %+v", pub)
	}
	for i, group := range groups {
		var count int64
		for _, n := range group {
			count += n.status(t).PublishedCards
		}
		if count != []int64{2, 2, 1}[i] {
			t.Fatal("wrong replica distribution")
		}
		found, err := a.Locate(t.Context(), b.ID(), 3)
		check(t, err)
		if found.Found == nil || found.Positions != i+1 || found.Queried > overlay.MaxQueries {
			t.Fatalf("fault at position %d %+v", i, found)
		}
		for _, n := range group {
			n.offline.Store(true)
		}
	}
	missing, err := a.Locate(t.Context(), b.ID(), 3)
	check(t, err)
	if missing.Found != nil || !missing.Incomplete || missing.Positions != 3 {
		t.Fatal("claimed success after total loss")
	}
	_, err = a.Locate(t.Context(), b.ID(), 4)
	want(t, err, p.ErrInvalid)
	_, err = b.Announce(t.Context(), 2, 3)
	want(t, err, p.ErrInvalid)
}

func TestSmallNetworkCannotDoubleCountPositions(t *testing.T) {
	f := world()
	a, seed := f.node(t), f.node(t)
	a.allow(t, seed, Permissions{Router: true})
	result, err := a.Announce(t.Context(), 5, 3)
	check(t, err)
	if result.Published != 1 || !result.Incomplete || seed.status(t).PublishedCards != 1 {
		t.Fatal("duplicate replica counted")
	}
}
