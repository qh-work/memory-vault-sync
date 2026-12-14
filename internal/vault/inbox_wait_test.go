package vault

import (
	"context"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

type waitedPage struct {
	page []Delivery
	err  error
}

func waitForChat(ctx context.Context, recipient, sender *endpoint, after uint64, wait time.Duration) <-chan waitedPage {
	done := make(chan waitedPage, 1)
	go func() {
		page, err := recipient.WaitActiveFrom(ctx, sender.ID(), after, 1, wait)
		done <- waitedPage{page, err}
	}()
	return done
}

func TestWaitActiveFromCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := world()
		a, b, other := f.node(t), f.node(t), f.node(t)
		check(t, a.BindChat("blue", directChat(a, b), b.card))
		check(t, a.BindChat("green", directChat(a, other), other.card))
		start := time.Now()
		var readers [4]<-chan waitedPage
		for i := range readers {
			readers[i] = waitForChat(t.Context(), a, b, 0, time.Minute)
		}
		synctest.Wait()
		noise, err := other.self.Seal(a.card, p.Content{Text: "separate chat"}, 600, f.clock())
		check(t, err)
		_, _, err = a.save(noise, "")
		check(t, err)
		synctest.Wait()
		for _, done := range readers {
			if len(done) != 0 {
				t.Fatal("unrelated mail ended a wait")
			}
		}
		content := p.Content{Text: "Room?", Work: &p.Work{V: 1, Kind: "request"}}
		packet, err := b.self.Seal(a.card, content, 60, f.clock())
		check(t, err)
		receipt, fresh, err := a.save(packet, "")
		check(t, err)
		if !fresh || receipt.ID != packet.ID() {
			t.Fatal("expected a new committed receipt")
		}
		synctest.Wait()
		page, err := a.ReceiveActiveFrom(b.ID(), 0, 1)
		check(t, err)
		if len(page) != 1 || page[0].Seq != 1 || page[0].ID != receipt.ID || page[0].Ref == "" || page[0].Expires != 0 {
			t.Fatal("wrong private cursor or restricted request")
		}
		for _, done := range readers {
			r := <-done
			check(t, r.err)
			if !reflect.DeepEqual(r.page, page) || time.Since(start) != 0 {
				t.Fatal("a reader missed the committed page or waited until timeout")
			}
		}
		f.now.Add(60)
		hidden, err := a.WaitActiveFrom(t.Context(), b.ID(), 0, 1, time.Minute)
		check(t, err)
		if len(hidden) != 1 || time.Since(start) != 0 || f.calls.Load() != 0 {
			t.Fatal("an existing withheld slot must return immediately without transport")
		}
		assertWithheld(t, hidden[0], 1)
	})
}

func TestWaitActiveFromRacingCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := world()
		a, b := f.node(t), f.node(t)
		check(t, a.BindChat("blue", directChat(a, b), b.card))
		start := time.Now()
		for after := uint64(0); after < 4; after++ {
			packet, err := b.self.Seal(a.card, p.Content{Text: "next"}, 600, f.clock())
			check(t, err)
			// Do not wait for the reader to subscribe. Either the initial
			// snapshot or the notification must find this very commit.
			done := waitForChat(t.Context(), a, b, after, time.Minute)
			_, _, err = a.save(packet, "")
			check(t, err)
			r := <-done
			check(t, r.err)
			if len(r.page) != 1 || r.page[0].Seq != after+1 || r.page[0].ID != packet.ID() || time.Since(start) != 0 {
				t.Fatal("lost a commit while entering the wait")
			}
		}
	})
}

func TestWaitActiveFromDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := world()
		a, b, other := f.node(t), f.node(t), f.node(t)
		check(t, a.BindChat("blue", directChat(a, b), b.card))
		a.allow(t, other, Permissions{Receive: true})
		packet, err := b.self.Seal(a.card, p.Content{Text: "first"}, 600, f.clock())
		check(t, err)
		_, _, err = a.save(packet, "")
		check(t, err)
		start := time.Now()
		done := waitForChat(t.Context(), a, b, 1, time.Second)
		synctest.Wait()
		change := a.watchInbox()
		time.Sleep(300 * time.Millisecond)
		_, fresh, err := a.save(packet, "")
		check(t, err)
		check(t, a.db.Update(func(*s.Tx) error { return nil }))
		if fresh || change != a.watchInbox() {
			t.Fatal("a duplicate or empty write triggered a notification")
		}
		time.Sleep(300 * time.Millisecond)
		noise, err := other.self.Seal(a.card, p.Content{Text: "elsewhere"}, 600, f.clock())
		check(t, err)
		_, _, err = a.save(noise, "")
		check(t, err)
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("returned early after unrelated traffic")
		}
		r := <-done
		check(t, r.err)
		empty, err := a.ReceiveActiveFrom(b.ID(), 1, 1)
		check(t, err)
		if time.Since(start) != time.Second || len(r.page) != 0 || !reflect.DeepEqual(r.page, empty) || f.calls.Load() != 0 {
			t.Fatal("wait changed the original deadline or the empty local page")
		}
	})
}

func TestWaitActiveFromCancelAndRevoke(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := world()
		a, b := f.node(t), f.node(t)
		check(t, a.BindChat("blue", directChat(a, b), b.card))
		start := time.Now()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stopped := waitForChat(ctx, a, b, 0, time.Minute)
		remaining := waitForChat(t.Context(), a, b, 0, time.Millisecond)
		synctest.Wait()
		cancel()
		r := <-stopped
		want(t, r.err, p.ErrOffline)
		if time.Since(start) != 0 || r.page != nil || len(remaining) != 0 {
			t.Fatal("cancellation must stop only its own reader immediately")
		}
		// No delivery wakes this reader. The timeout must recheck the grant.
		check(t, a.Unpair("blue"))
		r = <-remaining
		want(t, r.err, p.ErrAuth)
		if r.page != nil || time.Since(start) != time.Millisecond {
			t.Fatal("lost grant returned a page or held a lock")
		}
	})
}

func TestWaitActiveFromBounds(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	a.allow(t, b, Permissions{Receive: true})
	_, err := a.WaitActiveFrom(t.Context(), b.ID(), 0, 1, time.Millisecond)
	want(t, err, p.ErrAuth)
	for _, tc := range []struct {
		id    string
		after uint64
		limit int
		wait  time.Duration
	}{
		{"", 0, 1, time.Millisecond},
		{"blue", 0, 1, time.Millisecond},
		{b.ID(), p.MaxRevision + 1, 1, time.Millisecond},
		{b.ID(), 0, 0, time.Millisecond},
		{b.ID(), 0, p.MaxPage + 1, time.Millisecond},
		{b.ID(), 0, 1, time.Millisecond - 1},
		{b.ID(), 0, 1, time.Minute + 1},
	} {
		page, err := a.WaitActiveFrom(t.Context(), tc.id, tc.after, tc.limit, tc.wait)
		want(t, err, p.ErrInvalid)
		if page != nil {
			t.Fatal("invalid request returned a page")
		}
	}
}
