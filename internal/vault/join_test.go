package vault

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func (e *endpoint) volunteer(t *testing.T) {
	t.Helper()
	e.openRouting = true
	var err error
	e.card, err = e.Card(e.card.Endpoints)
	check(t, err)
}
func TestVolunteerHandshakeAndRevocation(t *testing.T) {
	f := world()
	a, b, other := f.node(t), f.node(t), f.node(t)
	_, err := a.Join(t.Context())
	want(t, err, p.ErrAuth)
	b.volunteer(t)
	_, err = b.joinPeer(a.ID(), a.card)
	want(t, err, p.ErrAuth)
	a.volunteer(t)
	_, err = b.joinPeer(other.ID(), a.card)
	want(t, err, p.ErrAuth)
	a.allow(t, b, Permissions{Router: true, Introduce: true})
	result, err := a.Join(t.Context())
	check(t, err)
	if result.Admitted != 1 || b.status(t).LearnedRoutes != 1 || b.status(t).PublishedCards != 0 {
		t.Fatal("join or publication scope")
	}
	// Successful routing confers no mailbox, import or connection permissions.
	_, err = b.Peer(a.ID())
	want(t, err, p.ErrAuth)
	_, err = b.Send(Post{To: a.ID(), Text: "unapproved", Request: "unenrolled"})
	want(t, err, p.ErrAuth)
	b.restart(t)
	b.volunteer(t)
	r, err := b.find(other.ID())
	check(t, err)
	if len(r.Closer) != 1 || r.Closer[0].ID != a.ID() {
		t.Fatal("lost learned route")
	}
	check(t, b.Revoke(a.ID()))
	if b.status(t).LearnedRoutes != 0 {
		t.Fatal("route survived revocation")
	}
	_, err = b.joinPeer(a.ID(), a.card)
	want(t, err, p.ErrAuth)
	want(t, b.Trust(a.ID(), Peer{Card: a.card, Allow: Permissions{Router: true}}, false), p.ErrAuth)
	check(t, b.Trust(a.ID(), Peer{Card: a.card, Allow: Permissions{Router: true}}, true))
	r, err = b.find(other.ID())
	check(t, err)
	if len(r.Closer) != 0 {
		t.Fatal("private seed disclosed")
	}
}

func TestRoutingDiversityAndFullBucket(t *testing.T) {
	f := world()
	b := f.node(t)
	b.volunteer(t)
	var same []*p.Identity
	for len(same) < bucketSize+4 {
		id, err := p.NewIdentity([]byte(p.RandomID()[:32]))
		check(t, err)
		if bucket(b.ID(), id.ID) == 0 {
			same = append(same, id)
		}
	}
	for index, identity := range same {
		address := fmt.Sprintf("198.80.%d.1:1111", max(0, index-3))
		card, err := identity.Advertise([]string{address}, 1, f.clock(), true)
		check(t, err)
		ok, err := b.learn(card)
		check(t, err)
		if ok != (index < 2 || index >= 4 && index < bucketSize+2) {
			t.Fatalf("incorrect network limit at %d", index)
		}
	}
	if b.status(t).LearnedRoutes != bucketSize {
		t.Fatal("bucket overfull")
	}
	f.now.Add(p.MaxCardTTL)
	c, err := same[len(same)-1].Advertise([]string{"198.80.1.1:1111"}, 2, f.clock(), true)
	check(t, err)
	learned, err := b.learn(c)
	check(t, err)
	if !learned || b.status(t).LearnedRoutes != 1 {
		t.Fatal("stale peers not removed")
	}
}

func TestLookupAdvancesWhileSeedIsSilent(t *testing.T) {
	f := world()
	a, b, fast, slow, next := f.node(t), f.node(t), f.node(t), f.node(t), f.node(t)
	a.allow(t, fast, Permissions{Router: true})
	a.allow(t, slow, Permissions{Router: true})
	fast.allow(t, next, Permissions{Router: true, Introduce: true})
	check(t, next.publish(b.ID(), b.card))
	released := make(chan struct{})
	var stalled atomic.Bool
	a.network = transportFunc(func(ctx context.Context, c p.Card, r p.Request) (p.Response, error) {
		switch c.ID {
		case slow.ID():
			select {
			case <-ctx.Done():
				stalled.Store(true)
			case <-released:
			}
			return p.Response{}, p.ErrOffline
		case next.ID():
			close(released)
		}
		return a.call(ctx, c, r)
	})
	result, err := a.Locate(t.Context(), b.ID(), 1)
	check(t, err)
	if stalled.Load() || result.Found == nil || result.Queried != 3 || !result.Incomplete {
		t.Fatalf("blocked on silent peer %+v", result)
	}
}

func TestRouterRefreshAndEviction(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	_, err := a.Refresh(t.Context())
	want(t, err, p.ErrAuth)
	a.volunteer(t)
	b.volunteer(t)
	a.allow(t, b, Permissions{Router: true})
	_, err = a.Join(t.Context())
	check(t, err)
	a.offline.Store(true)
	for range 2 {
		report, err := b.Refresh(t.Context())
		check(t, err)
		if report.Failed != 1 || report.Evicted != 0 {
			t.Fatal("premature eviction")
		}
	}
	a.offline.Store(false)
	report, err := b.Refresh(t.Context())
	check(t, err)
	if report.Checked != 1 || report.Live != 1 {
		t.Fatal("refresh failed")
	}
	a.offline.Store(true)
	for i := range 3 {
		report, err = b.Refresh(t.Context())
		check(t, err)
		if report.Failed != 1 || (report.Evicted == 1) != (i == 2) {
			t.Fatal("incorrect failure accounting")
		}
		if i == 0 {
			b.restart(t)
			b.volunteer(t)
		}
	}
	if b.status(t).LearnedRoutes != 0 {
		t.Fatal("stale route retained")
	}
	a.offline.Store(false)
	if _, err := a.Peer(b.ID()); err != nil {
		t.Fatal("manual seed changed")
	}
}
