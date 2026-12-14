package vault

import (
	"encoding/base64"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// A short handle correlates a request with later notices in a single profile.
// The encrypted field on the wire always binds the complete original packet.
// No identifier supplied in message text participates in this association.
func requestRef(tx *s.Tx, id string) string {
	h := tx.Blind("request-ref", id)
	return base64.RawURLEncoding.EncodeToString([]byte(h[:16]))
}

// Reply resolves a local handle. Send independently checks the entire request
// and the current contact in the transaction that creates the outbound job.
func (v *Vault) Reply(post Post, ref string) (Progress, error) {
	if post.Work == nil || post.Work.Kind != "notice" || post.ReplyTo != "" || len(ref) != 22 {
		return Progress{}, p.ErrInvalid
	}
	err := v.db.View(func(tx *s.Tx) error {
		id, ok, err := s.Get[string](tx, "replies", tx.Blind("reply", ref))
		if err != nil {
			return err
		}
		if !ok || requestRef(tx, id) != ref {
			return p.ErrAuth
		}
		post.ReplyTo = id
		return nil
	})
	if err != nil {
		return Progress{}, err
	}
	return v.Send(post)
}

// An outgoing reply must reference an unconsumed, live request by this peer.
func inboundRequest(tx *s.Tx, c contact, id string, now int64) (savedMessage, error) {
	m, err := s.MustGet[savedMessage](tx, "seen", tx.Blind("seen", id))
	if err != nil {
		return savedMessage{}, err
	}
	gen, err := generation(tx)
	if err != nil {
		return savedMessage{}, err
	}
	if !m.Request || m.Seq == 0 || m.Receipt.ID != id || m.Receipt.From != c.Card.ID ||
		m.Receipt.To != tx.LocalID() || m.Epoch != c.Epoch || m.Generation != gen || !c.Allow.Receive {
		return savedMessage{}, p.ErrAuth
	}
	if m.Expires <= now {
		return savedMessage{}, p.ErrExpired
	}
	return m, nil
}

// A valid notice can arrive before a lost delivery receipt. The local,
// authenticated outbox still has to attest to the precise request and peer.
func outgoingRequest(tx *s.Tx, from string, body p.Content, gen string, epoch uint64, expires, now int64) error {
	id := body.ReplyTo
	j, err := loadJob(tx, id)
	if err != nil {
		return err
	}
	if j.ID != id || j.Guard == nil || j.Guard.Kind != "request" ||
		j.Guard.Generation != gen || j.To != from || j.Epoch != epoch || expires > j.Expires ||
		j.Packet == nil && j.State != "saved" {
		return p.ErrAuth
	}
	// Older request jobs have no digest. Plain notices remain compatible,
	// but a signed claim must match the question stored by this host.
	if a := body.Answer; a != nil {
		if j.Guard.QuestionSHA256 == "" || a.QuestionSHA256 != j.Guard.QuestionSHA256 {
			return p.ErrAuth
		}
		if a.AsOf > now {
			return p.ErrExpired
		}
	}
	if j.Expires <= now {
		return p.ErrExpired
	}
	return nil
}
