package vault

import (
	"context"
	"errors"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// A relay invitation uses the same finite B -> A lane and authenticated
// transport as ordinary encrypted mail. Neither endpoint needs a listener.
// Only the two foreground host commands implement this exchange.
func (v *Vault) pairRelay(id string) (p.Card, error) {
	r, err := v.Peer(id)
	if err != nil {
		return p.Card{}, err
	}
	if !r.Allow.Relay {
		return p.Card{}, p.ErrAuth
	}
	return r.Card, nil
}

func pairWait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return p.ErrExpired
	case <-time.After(time.Second):
		return nil
	}
}

// AnswerPair accepts only a receipt signed by the inviter for this randomized
// response. A relay claiming storage cannot establish a contact.
func (v *Vault) AnswerPair(ctx context.Context, inv p.Invitation, own p.Card, token string) error {
	relay, err := v.pairRelay(inv.Via)
	if err != nil {
		return err
	}
	packet, err := v.self.SealPair(inv, token, own, v.now())
	if err != nil {
		return err
	}
	req := p.Request{Op: "put", Packet: &packet}
	for ctx.Err() == nil && v.now().Unix() < inv.Until {
		reply, err := v.exchange(ctx, relay, req)
		switch {
		case err == nil && reply.Receipt != nil:
			return reply.Receipt.Verify(packet.ID(), packet.Header, v.now().Unix())
		case err == nil && reply.Stored:
			req = p.Request{Op: "check", ID: packet.ID(), Peer: inv.Card.ID}
		case err == nil:
			return p.ErrInvalid
		case missing(err):
			req = p.Request{Op: "put", Packet: &packet}
		case !errors.Is(err, p.ErrOffline) && !errors.Is(err, p.ErrBusy):
			return err
		}
		if err := pairWait(ctx); err != nil {
			return err
		}
	}
	return p.ErrExpired
}

// PairWatermark runs BEFORE the invitation is disclosed. Anything already
// queued cannot be an answer. Snapshotting this high-water mark costs one
// page even when the shared mailbox has thousands of old messages.
func (v *Vault) PairWatermark(ctx context.Context, via string) (uint64, error) {
	relay, err := v.pairRelay(via)
	if err != nil {
		return 0, err
	}
	page, err := v.exchange(ctx, relay, p.Request{Op: "fetch"})
	if err != nil {
		return 0, err
	}
	if !validPage(pollTarget{}, page, v.ID()) {
		return 0, p.ErrInvalid
	}
	return max(page.After, page.Through), nil
}

// AwaitPair scans a bounded mailbox snapshot without touching the regular
// inbox or its cursor. No unrelated ciphertext is acknowledged, even when
// the relay mixes mail and pairing replies on the same page.
func (v *Vault) AwaitPair(ctx context.Context, name string, chat Chat, token string, high uint64) (string, error) {
	relay, err := v.pairRelay(chat.Via)
	if err != nil {
		return "", err
	}
	target := pollTarget{After: high}
	for page := 1; ctx.Err() == nil; page++ {
		through := target.Through
		if target.After >= p.MaxRevision {
			return "", p.ErrCapacity
		}
		if target.After != 0 && through == 0 {
			// Start a fresh bounded snapshot after the completed prefix.
			// The relay clamps the ceiling to the current mailbox sequence.
			through = p.MaxRevision
		}
		reply, err := v.exchange(ctx, relay, p.Request{Op: "fetch", After: target.After, Through: through})
		if err == nil {
			if !validPage(target, reply, v.ID()) {
				return "", p.ErrInvalid
			}
			for _, item := range reply.Items {
				packet := item.Packet
				if chat.ID != "" && chat.ID != packet.From {
					continue
				}
				card, err := v.self.OpenPair(packet, token, v.now().Unix())
				if err != nil {
					continue
				}
				if ctx.Err() != nil {
					return "", p.ErrExpired
				}
				candidate := chat
				candidate.ID = card.ID
				if err := v.BindChat(name, candidate, card); err != nil {
					return "", err
				}
				receipt, err := v.self.Receipt(packet, v.now().Unix())
				if err != nil {
					return "", err
				}
				for {
					_, err = v.exchange(ctx, relay, p.Request{Op: "confirm", Receipt: &receipt})
					if !errors.Is(err, p.ErrOffline) && !errors.Is(err, p.ErrBusy) {
						return card.ID, err
					}
					if err := pairWait(ctx); err != nil {
						return "", err
					}
				}
			}
			target.After, target.Through = max(target.After, reply.After), reply.Through
			if target.Through != 0 && page%4 != 0 {
				continue
			}
		} else if !errors.Is(err, p.ErrOffline) && !errors.Is(err, p.ErrBusy) {
			return "", err
		}
		if err := pairWait(ctx); err != nil {
			return "", err
		}
	}
	return "", p.ErrExpired
}
