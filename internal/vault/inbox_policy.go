package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// ReceiveActive is the restricted inbox view. A withheld slot has only Seq
// set. It counts against the page limit so callers can advance past old mail
// without an unbounded scan. Receive still returns the operator's history.
func (v *Vault) ReceiveActive(after uint64, limit int) ([]Delivery, error) {
	return v.receiveActive("", after, limit)
}

// ReceiveActiveFrom uses the private per-chat cursor of ReceiveFrom. An
// invalid chat cannot be used to learn even the number of occupied slots.
func (v *Vault) ReceiveActiveFrom(id string, after uint64, limit int) ([]Delivery, error) {
	if !p.ValidID(id) {
		return nil, p.ErrInvalid
	}
	return v.receiveActive(id, after, limit)
}

func (v *Vault) receiveActive(id string, after uint64, limit int) ([]Delivery, error) {
	if after > p.MaxRevision || limit < 1 || limit > p.MaxPage {
		return nil, p.ErrInvalid
	}
	v.policy.RLock()
	defer v.policy.RUnlock()
	var out []Delivery
	err := v.db.View(func(tx *s.Tx) error {
		now := v.now().Unix()
		if err := clockOK(tx, now); err != nil {
			return err
		}
		bucket, prefix := "inbox", ""
		var chat *contact
		if id != "" {
			c, err := active(tx, id, now)
			if err != nil {
				return err
			}
			if err := c.checkPair(tx, now); err != nil {
				return err
			}
			chat = &c
			bucket, prefix = "chatInbox", tx.Blind("chatInbox", id)
		}
		for _, key := range tx.Keys(bucket, prefix, prefix+s.Number(after), limit) {
			if len(key) != len(prefix)+8 || s.Seq(key) > p.MaxRevision {
				return p.ErrCorrupt
			}
			out = append(out, activeSlot(tx, key, chat, now))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func activeSlot(tx *s.Tx, key string, chat *contact, now int64) Delivery {
	cursor := s.Seq(key)
	hidden := Delivery{Seq: cursor}
	seq := cursor
	if chat != nil {
		var err error
		seq, err = s.MustGet[uint64](tx, "chatInbox", key)
		if err != nil || seq == 0 || seq > p.MaxRevision {
			return hidden
		}
	}
	d, err := s.MustGet[Delivery](tx, "inbox", s.Number(seq))
	if err != nil || d.Seq != seq || !p.ValidID(d.ID) || !p.ValidID(d.From) || d.Created <= 0 {
		return hidden
	}
	// The authenticated store holds the original inbox row and receipt in
	// the same commit. Expiry sweeping clears Expires on unconsumed mail.
	m, err := s.MustGet[savedMessage](tx, "seen", tx.Blind("seen", d.ID))
	if err != nil || m.Seq != seq || m.Expires <= now || m.Epoch == 0 ||
		m.Receipt.ID != d.ID || m.Receipt.From != d.From || m.Receipt.To != tx.LocalID() ||
		len(m.Receipt.Signature) != p.SignatureSize ||
		m.Receipt.At > now || m.Receipt.At >= m.Expires || m.Receipt.At < d.Created-p.MaxClockSkew {
		return hidden
	}
	if d.Work != nil {
		gen, err := generation(tx)
		if err != nil || gen != m.Generation || !workVisible(tx, d, now) {
			return hidden
		}
		if d.Work.Kind == "request" && m.Request {
			d.Ref = requestRef(tx, d.ID)
		} else if d.Work.Kind == "notice" && d.ReplyTo != "" {
			if outgoingRequest(tx, d.From, d.Content, gen, m.Epoch, m.Expires, now) != nil {
				return hidden
			}
			d.Ref = requestRef(tx, d.ReplyTo)
		}
	}
	if chat != nil {
		if d.From != chat.Card.ID || m.ChatSeq != cursor || cursor > chat.Pair.Received ||
			chat.Epoch != m.Epoch || len(d.Records) != 0 {
			return hidden
		}
	} else {
		c, err := active(tx, d.From, now)
		if err != nil || !c.Allow.Receive || c.Epoch != m.Epoch {
			return hidden
		}
		if c.Pair != nil {
			if c.checkPair(tx, now) != nil || m.ChatSeq == 0 || m.ChatSeq > c.Pair.Received || len(d.Records) != 0 {
				return hidden
			}
			index := tx.Blind("chatInbox", d.From) + s.Number(m.ChatSeq)
			if global, err := s.MustGet[uint64](tx, "chatInbox", index); err != nil || global != seq {
				return hidden
			}
		} else if m.ChatSeq != 0 {
			return hidden
		}
	}
	d.Seq = cursor
	d.Expires = 0 // Only the operator history exposes request deadlines.
	return d
}

// Do not present a positive proposal or vote after a veto, a conflicting
// decision or cancellation. Only the operator retains the original history.
func workVisible(tx *s.Tx, d Delivery, now int64) bool {
	switch d.Work.Kind {
	case "proposal":
		a, err := agreementAt(tx, d.ID, now)
		return err == nil && a.Proposer == d.From && a.Terms == p.Digest([]byte(d.Text)) &&
			(a.State == "pending" || a.State == "awaiting_receipt" || a.State == "agreed")
	case "agree":
		a, err := agreementAt(tx, d.ReplyTo, now)
		if err != nil || a.Respondent != d.From || a.State != "agreed" {
			return false
		}
		m, err := s.MustGet[proposal](tx, "proposals", tx.Blind("proposal", d.ReplyTo))
		return err == nil && m.Response == d.ID
	case "notice", "request", "command", "decline", "withdraw":
		return true
	default:
		return false
	}
}
