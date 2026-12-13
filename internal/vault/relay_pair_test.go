package vault

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestInvitationStartsAfterOldMailboxAndConfirmsOnlyProof(t *testing.T) {
	f := world()
	a, b, r := f.node(t), f.node(t), f.node(t)
	a.allow(t, r, Permissions{Relay: true})
	own, err := a.PairCard(nil)
	check(t, err)
	card, err := b.PairCard(nil)
	check(t, err)
	chat := Chat{ID: b.ID(), Scope: link.Loopback, Via: r.ID()}
	check(t, a.CheckChat("blue", chat))
	const previous = 1800
	var calls int
	var packet p.Packet
	a.network = transportFunc(func(ctx context.Context, to p.Card, req p.Request) (p.Response, error) {
		calls++
		if to.ID != r.ID() || req.Validate() != nil {
			return p.Response{}, p.ErrAuth
		}
		switch calls {
		case 1:
			if req.Op != "fetch" || req.After != 0 || req.Through != 0 {
				return p.Response{}, p.ErrInvalid
			}
			return p.Response{After: 6, Through: previous}, nil
		case 2:
			if req.Op != "fetch" || req.After != previous || req.Through != p.MaxRevision {
				return p.Response{}, p.ErrInvalid
			}
			ordinary, err := b.self.Seal(own, p.Content{Text: "unrelated mail remains queued"}, 600, f.clock())
			if err != nil {
				return p.Response{}, err
			}
			return p.Response{After: previous + 2, Items: []p.Item{{Seq: previous + 1, Packet: ordinary}, {Seq: previous + 2, Packet: packet}}}, nil
		case 3:
			if req.Op != "confirm" || req.Receipt.Verify(packet.ID(), packet.Header, f.clock().Unix()) != nil {
				return p.Response{}, p.ErrAuth
			}
			if _, err := a.Chat("blue"); err != nil {
				return p.Response{}, err
			}
			return p.Response{}, nil
		}
		return p.Response{}, p.ErrInvalid
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	high, err := a.PairWatermark(ctx, r.ID())
	check(t, err)
	if high != previous {
		t.Fatal("missing high watermark")
	}
	token, err := a.self.Invite(own, b.ID(), r.ID(), f.clock())
	check(t, err)
	inv, err := b.self.ReadInvite(token, a.ID(), r.ID(), f.clock().Unix())
	check(t, err)
	packet, err = b.self.SealPair(inv, token, card, f.clock())
	check(t, err)
	peer, err := a.AwaitPair(ctx, "blue", chat, token, high)
	check(t, err)
	if calls != 3 || peer != b.ID() {
		t.Fatal("invitation scanned historic mail or missed response")
	}
	st, err := a.Status()
	check(t, err)
	if st.Inbox != 0 || st.Memories != 0 {
		t.Fatal("invitation affected inbox or memory")
	}
	if _, err := a.Handle(b.ID(), p.Request{Op: "pair", ID: p.Digest([]byte(token)), Card: &card}); !errors.Is(err, p.ErrInvalid) {
		t.Fatal("ordinary listener accepted pairing")
	}
}

func TestRelayClaimCannotCompletePairing(t *testing.T) {
	f := world()
	a, b, r := f.node(t), f.node(t), f.node(t)
	b.allow(t, r, Permissions{Relay: true})
	own, err := a.PairCard(nil)
	check(t, err)
	card, err := b.PairCard(nil)
	check(t, err)
	token, err := a.self.Invite(own, b.ID(), r.ID(), f.clock())
	check(t, err)
	inv, err := b.self.ReadInvite(token, a.ID(), r.ID(), f.clock().Unix())
	check(t, err)
	b.network = transportFunc(func(_ context.Context, _ p.Card, req p.Request) (p.Response, error) {
		if req.Op != "put" {
			return p.Response{}, p.ErrInvalid
		}
		return p.Response{Stored: true, Receipt: &p.Receipt{}}, nil
	})
	want(t, b.AnswerPair(t.Context(), inv, card, token), p.ErrAuth)
	if _, err := b.Peer(a.ID()); err == nil {
		t.Fatal("granted without recipient evidence")
	}
}
