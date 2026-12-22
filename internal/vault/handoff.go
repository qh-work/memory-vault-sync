package vault

import (
	"context"
	"regexp"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// Handoff is an explicitly approved snapshot, never the result of searching
// another user's notes. One issuing identity owns a revision stream per item.
type Handoff struct {
	Item     string `json:"item"`
	Revision int64  `json:"revision"`
	State    string `json:"state"`
	Summary  string `json:"summary,omitempty"`
	Next     string `json:"next,omitempty"`
}

type HandoffQuery struct {
	Item        string `json:"item"`
	MinRevision int64  `json:"min_revision,omitzero"`
}

const handoffRule = "memory-vault/handoff-v1"

var itemName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$`)

func (q HandoffQuery) Validate() error {
	if !itemName.MatchString(q.Item) || q.MinRevision < 0 || q.MinRevision > p.MaxRevision {
		return p.ErrInvalid
	}
	return p.Text(q.Item, 48)
}

func (q HandoffQuery) question() string { return handoffRule + " " + q.Item }

func (h Handoff) Statement() (string, error) {
	if (HandoffQuery{Item: h.Item, MinRevision: h.Revision}).Validate() != nil || h.Revision < 1 {
		return "", p.ErrInvalid
	}
	switch h.State {
	case "active":
		if h.Summary == "" {
			return "", p.ErrInvalid
		}
	case "cancelled":
		// Don't carry a stale instruction in a cancellation.
		if h.Summary != "" || h.Next != "" {
			return "", p.ErrInvalid
		}
	case "paused", "done":
		if h.Next != "" {
			return "", p.ErrInvalid
		}
	default:
		return "", p.ErrInvalid
	}
	for _, field := range []string{h.Summary, h.Next} {
		if field != "" {
			if err := p.Text(field, 1024); err != nil {
				return "", err
			}
		}
	}
	raw, err := p.Encode(h)
	if err != nil {
		return "", err
	}
	return string(raw), p.Text(string(raw), 2048)
}

// Only a digest and revision are retained here. No remote annotation can
// modify a local topic, enter recall, or authorize an action. Keep the floor
// across chat renewal. A restored backup still needs independent reconciliation.
func (v *Vault) pinHandoff(author string, h Handoff) error {
	statement, err := h.Statement()
	if err != nil {
		return err
	}
	type marker struct {
		Revision int64
		Digest   string
	}
	next := marker{h.Revision, p.Digest([]byte(statement))}
	return v.db.Update(func(tx *s.Tx) error {
		if err := clockOK(tx, v.now().Unix()); err != nil {
			return err
		}
		key := tx.Blind("handoff-v1", author, h.Item)
		prior, ok, err := s.Get[marker](tx, "handoffs", key)
		if err != nil {
			return err
		}
		if ok {
			if prior == next {
				return nil
			}
			if next.Revision <= prior.Revision {
				return p.ErrConflict
			}
		} else if err := tx.Adjust("handoff-items", 1, 16384); err != nil {
			return err
		}
		return s.Put(tx, "handoffs", key, next)
	})
}

// The caller opens one host-approved exchange on an existing paired contact.
// Snapshot the cursor before starting the listener. Old mail never solicits
// another answer and cannot be used as fallback if the peer is offline.
func (v *Vault) HandoffStart(peer string, offer *Handoff) (uint64, error) {
	var after uint64
	err := v.db.View(func(tx *s.Tx) error {
		now := v.now().Unix()
		c, err := active(tx, peer, now)
		if err != nil {
			return err
		}
		if err := c.checkPair(tx, now); err != nil {
			return err
		}
		after = c.Pair.Received
		return nil
	})
	if err == nil && offer != nil {
		err = v.pinHandoff(v.ID(), *offer)
	}
	return after, err
}

// Bound unrelated traffic. Read only active rows on this paired contact,
// using the existing wake-up path and no generic background sync.
func (v *Vault) handoffMail(ctx context.Context, peer string, after uint64, match func(Delivery) bool) (Delivery, error) {
	for pages := 0; pages < 12; pages++ {
		page, err := v.WaitActiveFrom(ctx, peer, after, p.MaxPage, 30*time.Second)
		if err != nil {
			return Delivery{}, err
		}
		if len(page) == 0 {
			return Delivery{}, p.ErrOffline
		}
		for _, m := range page {
			after = m.Seq
			if m.From == peer && match(m) {
				return m, nil
			}
		}
	}
	return Delivery{}, p.ErrCapacity
}

// These live checks retry only their own fresh packet. Cancel an unsent job
// on normal failure to avoid a later chat retry disclosing an obsolete offer.
func (v *Vault) deliverHandoff(ctx context.Context, id string) error {
	sent, err := v.Retry(ctx, id)
	if err == nil && sent.State == "saved" && sent.Receipt != nil {
		return nil
	}
	if _, cancelErr := v.Cancel(id); cancelErr != nil {
		return cancelErr
	}
	if err != nil {
		return err
	}
	return p.ErrOffline
}

// OfferHandoff answers at most one exact request from the approved contact.
// The CLI holds the profile exclusively for the whole exchange.
func (v *Vault) OfferHandoff(ctx context.Context, peer string, after uint64, h Handoff) error {
	statement, err := h.Statement()
	if err != nil {
		return err
	}
	question := HandoffQuery{Item: h.Item}.question()
	m, err := v.handoffMail(ctx, peer, after, func(d Delivery) bool {
		return d.Work != nil && d.Work.Kind == "request" && d.Text == question
	})
	if err != nil {
		return err
	}
	if err := v.pinHandoff(v.ID(), h); err != nil {
		return err
	}
	now := v.now().Unix()
	job, err := v.Answer(AnswerArgs{Request: p.RandomID(), To: peer, ReplyTo: m.ID, Question: question, Rule: handoffRule, Statement: statement, AsOf: now, Expires: now + 90})
	if err != nil {
		return err
	}
	return v.deliverHandoff(ctx, job.ID)
}

type HandoffResult struct {
	Ref     string  `json:"ref"`
	Handoff Handoff `json:"handoff"`
	AsOf    int64   `json:"as_of"`
	Expires int64   `json:"expires"`
}

func (v *Vault) CheckHandoff(ctx context.Context, peer string, after uint64, q HandoffQuery) (HandoffResult, error) {
	if err := q.Validate(); err != nil {
		return HandoffResult{}, err
	}
	job, err := v.Send(Post{Request: p.RandomID(), To: peer, Text: q.question(), TTL: 180, Work: &p.Work{V: 1, Kind: "request"}})
	if err != nil {
		return HandoffResult{}, err
	}
	if err := v.deliverHandoff(ctx, job.ID); err != nil {
		return HandoffResult{}, err
	}
	m, err := v.handoffMail(ctx, peer, after, func(d Delivery) bool { return d.ReplyTo == job.ID && d.Answer != nil })
	if err != nil {
		return HandoffResult{}, err
	}
	checked, err := v.checkHandoffAnswer(peer, job.ID, q, *m.Answer)
	if err != nil {
		return HandoffResult{}, err
	}
	checked.Ref = job.Ref
	return checked, nil
}

func (v *Vault) checkHandoffAnswer(peer, id string, q HandoffQuery, a p.SignedAnswer) (HandoffResult, error) {
	if err := a.Verify(peer, v.ID(), id, q.question(), handoffRule, 90, v.now().Unix()); err != nil {
		return HandoffResult{}, err
	}
	var h Handoff
	if p.DecodeCanonical([]byte(a.Statement), &h) != nil || h.Item != q.Item {
		return HandoffResult{}, p.ErrInvalid
	}
	if h.Revision < q.MinRevision {
		return HandoffResult{}, p.ErrConflict
	}
	if err := v.pinHandoff(peer, h); err != nil {
		return HandoffResult{}, err
	}
	return HandoffResult{Handoff: h, AsOf: a.AsOf, Expires: a.Expires}, nil
}
