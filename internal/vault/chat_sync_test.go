package vault

import (
	"context"
	"testing"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func sharedChatMailbox(t *testing.T) (a, b, c, relay *endpoint) {
	t.Helper()
	f := world()
	a, b, c, relay = f.node(t), f.node(t), f.node(t), f.node(t)
	for _, peer := range []*endpoint{a, b, c} {
		peer.allow(t, relay, Permissions{Relay: true})
		var err error
		peer.card, err = peer.PairCard(nil)
		check(t, err)
	}
	for name, peer := range map[string]*endpoint{"blue": b, "red": c} {
		for _, direction := range [][2]*endpoint{{a, peer}, {peer, a}} {
			src, dst := direction[0], direction[1]
			chat := Chat{ID: dst.ID(), Via: relay.ID(), Scope: link.Loopback}
			check(t, src.BindChat(name, chat, dst.card))
			check(t, relay.SetLane(Lane{src.ID(), dst.ID(), f.now.Load() + 2*86400, 32, 1 << 20}))
		}
	}
	return a, b, c, relay
}

func TestChatSyncIsolatedAcrossSharedMailbox(t *testing.T) {
	a, b, c, _ := sharedChatMailbox(t)
	// Skip three unrelated pages in one call. Red's cursor and mail must
	// remain untouched.
	var red Progress
	for range 3 * p.MaxPage {
		red = c.send(t, a)
		c.retry(t, red.ID, "stored")
	}
	early := b.send(t, a)
	b.retry(t, early.ID, "stored")
	check(t, a.SyncChat(t.Context(), b.ID(), false, true))
	b.retry(t, early.ID, "saved")
	c.retry(t, red.ID, "stored")
	// More than four unrelated pages must be bounded and resumable.
	// Read-only checks must not drain the outbox.
	for range p.MaxPage + 1 {
		red = c.send(t, a)
		c.retry(t, red.ID, "stored")
	}
	blue := b.send(t, a)
	b.retry(t, blue.ID, "stored")
	outBlue, outRed := a.send(t, b), a.send(t, c)
	before := a.f.calls.Load()
	check(t, a.SyncChat(t.Context(), b.ID(), false, true))
	if a.f.calls.Load()-before != 4 || a.status(t).Inbox != 1 {
		t.Fatal("unexpected work for unrelated pages")
	}
	a.restart(t)
	check(t, a.SyncChat(t.Context(), b.ID(), false, true))
	if st := a.status(t); st.Inbox != 2 || st.Pending != 2 {
		t.Fatal("inbound-only chat touched other mail")
	}
	b.retry(t, blue.ID, "saved")
	c.retry(t, red.ID, "stored")
	check(t, a.SyncChat(t.Context(), b.ID(), false, false))
	for id, state := range map[string]string{outBlue.ID: "stored", outRed.ID: "queued"} {
		item, err := a.Progress(id)
		check(t, err)
		if item.State != state {
			t.Fatal("outbox retry crossed chat boundary")
		}
	}
	for range 5 {
		check(t, a.SyncChat(t.Context(), c.ID(), false, true))
	}
	c.retry(t, red.ID, "saved")
	if a.status(t).Inbox != 4*p.MaxPage+3 {
		t.Fatal("another conversation did not resume")
	}
}

func TestChatResumesOnlyCompleteSkippedPagesAfterTimeout(t *testing.T) {
	a, b, c, _ := sharedChatMailbox(t)
	const skip = 3 * p.MaxPage
	for range skip {
		c.retry(t, c.send(t, a).ID, "stored")
	}
	first, second := b.send(t, a), b.send(t, a)
	b.retry(t, first.ID, "stored")
	b.retry(t, second.ID, "stored")

	// Interrupt the fourth fetch. Losing the three completed pages here
	// would force every short poll to repeat them indefinitely.
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	a.network = transportFunc(func(ctx context.Context, card p.Card, q p.Request) (p.Response, error) {
		if q.Op == "fetch" && q.After == skip {
			stop()
			return p.Response{}, p.ErrOffline
		}
		return a.call(ctx, card, q)
	})
	want(t, a.SyncChat(ctx, b.ID(), true, true), p.ErrOffline)
	if a.status(t).Inbox != 0 {
		t.Fatal("stored an unrelated message")
	}

	// Interrupt confirmation of the first selected packet. The fourth
	// page must be replayed from the same boundary, including its first
	// packet, without making a duplicate local delivery.
	resume := func(stop context.CancelFunc) {
		a.restart(t)
		a.network = transportFunc(func(ctx context.Context, card p.Card, q p.Request) (p.Response, error) {
			if q.Op == "fetch" && (q.After != skip || q.Through != skip+2) {
				t.Errorf("wrong snapshot boundary after restart: %d/%d", q.After, q.Through)
			}
			if q.Op == "confirm" && stop != nil {
				stop()
				return p.Response{}, p.ErrOffline
			}
			return a.call(ctx, card, q)
		})
	}
	again, cancel := context.WithCancel(t.Context())
	defer cancel()
	resume(cancel)
	want(t, a.SyncChat(again, b.ID(), true, true), p.ErrOffline)
	if a.status(t).Inbox != 1 {
		t.Fatal("lost committed message or skipped cancellation")
	}
	b.retry(t, first.ID, "stored")
	resume(nil)
	check(t, a.SyncChat(t.Context(), b.ID(), false, true))
	got, err := a.ReceiveFrom(b.ID(), 0, p.MaxPage)
	check(t, err)
	if len(got) != 2 || got[0].ID != first.ID || got[1].ID != second.ID || got[1].Seq != 2 {
		t.Fatal("interruption lost or duplicated a message")
	}
	b.retry(t, first.ID, "saved")
	b.retry(t, second.ID, "saved")
}

func TestChatBlockedFetchCannotStarveDueMail(t *testing.T) {
	a, b, c, _ := sharedChatMailbox(t)
	blue, red := a.send(t, b), a.send(t, c)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	fetching, stored := make(chan struct{}), make(chan struct{})
	a.network = transportFunc(func(call context.Context, card p.Card, q p.Request) (p.Response, error) {
		switch q.Op {
		case "fetch":
			// Neither request can finish unless the two operations overlap.
			close(fetching)
			select {
			case <-stored:
				cancel()
			case <-call.Done():
			}
			return p.Response{}, p.ErrOffline
		case "put":
			select {
			case <-fetching:
			case <-call.Done():
				return p.Response{}, p.ErrOffline
			}
			reply, err := a.call(call, card, q)
			close(stored)
			return reply, err
		default:
			t.Errorf("unexpected operation %q", q.Op)
			return p.Response{}, p.ErrInvalid
		}
	})
	check(t, a.SyncChat(ctx, b.ID(), true, false))
	for id, state := range map[string]string{blue.ID: "stored", red.ID: "queued"} {
		progress, err := a.Progress(id)
		check(t, err)
		if progress.State != state {
			t.Fatalf("got %s, want %s", progress.State, state)
		}
	}

	// A timed-out poll without progress backs off across process restarts.
	// An explicit read can still request a fresh pass immediately.
	a.restart(t)
	before := a.f.calls.Load()
	check(t, a.SyncChat(t.Context(), b.ID(), true, true))
	if a.f.calls.Load() != before {
		t.Fatal("missing backoff")
	}
	check(t, a.SyncChat(t.Context(), b.ID(), false, true))
	if a.f.calls.Load() != before+1 {
		t.Fatal("manual read did not poll")
	}
}
