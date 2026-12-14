package vault

import (
	"slices"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

type Delivery struct {
	Seq     uint64 `json:"seq"`
	ID      string `json:"id"`
	From    string `json:"from"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires,omitzero"` // verified request deadline for the operator
	Ref     string `json:"-"`                // local preview handle only
	p.Content
}
type savedMessage struct {
	Receipt    p.Receipt
	Seq        uint64
	ChatSeq    uint64 `json:",omitzero"`
	Expires    int64
	Epoch      uint64
	Bytes      int64
	Generation string `json:",omitempty"`
	Request    bool   `json:",omitzero"`
}

// Save the inbox row and exact signed receipt together. No success is observable
// by the network before bbolt confirms the commit. Chat never enters recall.
func (v *Vault) save(packet p.Packet, relay string) (p.Receipt, bool, error) {
	now := v.now().Unix()
	check := func(tx *s.Tx) (contact, error) {
		c, err := active(tx, packet.From, now)
		if err != nil {
			return contact{}, err
		}
		if !c.Allow.Receive {
			return contact{}, p.ErrAuth
		}
		if c.Pair != nil {
			if relay != c.Pair.Via {
				return contact{}, p.ErrAuth
			}
			if err := c.checkPair(tx, now); err != nil {
				return contact{}, err
			}
			return c, nil
		}
		if relay != "" {
			via, err := active(tx, relay, now)
			if err != nil {
				return contact{}, err
			}
			if !via.Allow.Relay || !slices.Contains(c.Via, relay) {
				return contact{}, p.ErrAuth
			}
		}
		return c, nil
	}
	// A restored backup has durable receipts but no receive keys. For an
	// authenticated retry we can return precisely the original receipt.
	// Never re-admit a body or relax sender, path, clock or expiry checks.
	if packet.To != v.ID() {
		return p.Receipt{}, false, p.ErrAuth
	}
	var id string
	var receipt p.Receipt
	err := v.db.View(func(tx *s.Tx) error {
		if err := clockOK(tx, now); err != nil {
			return err
		}
		if _, err := check(tx); err != nil {
			return err
		}
		id = packet.ID()
		old, ok, err := s.Get[savedMessage](tx, "seen", tx.Blind("seen", id))
		if err != nil || !ok {
			return err
		}
		if err := packet.Verify(now); err != nil {
			return err
		}
		if err := old.Receipt.Verify(id, packet.Header, now); err != nil {
			return err
		}
		receipt = old.Receipt
		return nil
	})
	if err != nil || receipt.ID != "" {
		return receipt, false, err
	}
	c, err := v.self.Open(packet, now)
	if err != nil {
		return p.Receipt{}, false, err
	}
	var fresh bool
	err = v.db.Update(func(tx *s.Tx) error {
		now = v.now().Unix()
		if err := clockOK(tx, now); err != nil {
			return err
		}
		peer, err := check(tx)
		if err != nil {
			return err
		}
		if peer.Pair != nil && len(c.Records) != 0 {
			return p.ErrAuth
		}
		if packet.Expires <= now {
			return p.ErrExpired
		}
		key := tx.Blind("seen", id)
		old, ok, err := s.Get[savedMessage](tx, "seen", key)
		if err != nil {
			return err
		}
		if ok {
			receipt = old.Receipt
			return receipt.Verify(id, packet.Header, now)
		}
		charge := int64(len(packet.Cipher) + p.SignatureSize)
		var gen string
		if c.Work != nil {
			guard, err := trackWork(tx, peer, c, id, packet.Expires, now, false)
			if err != nil {
				return err
			}
			gen = guard.Generation
		}
		if err := tx.Adjust("seen", 1, 65536); err != nil {
			return err
		}
		if err := tx.Adjust("seen"+contactKey(tx, packet.From), 1, 4096); err != nil {
			return err
		}
		if err := tx.Adjust("inbox", 1, 16384); err != nil {
			return err
		}
		if err := tx.Adjust("inboxBytes", charge, 256<<20); err != nil {
			return err
		}
		if err := tx.Adjust("inboxBytes"+contactKey(tx, packet.From), charge, 32<<20); err != nil {
			return err
		}
		seq, err := tx.Next("inbox")
		if err != nil {
			return err
		}
		receipt, err = v.self.Receipt(packet, now)
		if err != nil {
			return err
		}
		message := Delivery{Seq: seq, ID: id, From: packet.From, Created: packet.Created, Content: c}
		saved := savedMessage{Receipt: receipt, Seq: seq, Expires: packet.Expires, Epoch: peer.Epoch, Bytes: charge, Generation: gen}
		if c.Work != nil && c.Work.Kind == "request" {
			message.Expires = packet.Expires
			saved.Request = true
			k := tx.Blind("reply", requestRef(tx, id))
			if _, exists, err := s.Get[string](tx, "replies", k); err != nil {
				return err
			} else if exists {
				return p.ErrConflict
			}
			if err := s.Put(tx, "replies", k, id); err != nil {
				return err
			}
		}
		if err := s.Put(tx, "inbox", s.Number(seq), message); err != nil {
			return err
		}
		if peer.Pair != nil {
			if peer.Pair.Received >= p.MaxRevision {
				return p.ErrCapacity
			}
			peer.Pair.Received++
			saved.ChatSeq = peer.Pair.Received
			if err := s.Put(tx, "contacts", contactKey(tx, packet.From), peer); err != nil {
				return err
			}
			if err := s.Put(tx, "chatInbox", tx.Blind("chatInbox", packet.From)+s.Number(saved.ChatSeq), seq); err != nil {
				return err
			}
		}
		if err := s.Put(tx, "seen", key, saved); err != nil {
			return err
		}
		fresh = true
		return schedule(tx, expiry{"seen", id, packet.Expires})
	})
	if err != nil {
		return p.Receipt{}, false, err
	}
	if fresh {
		v.notifyInbox()
	}
	return receipt, fresh, nil
}

func (v *Vault) Receive(after uint64, limit int) ([]Delivery, error) {
	if after > p.MaxRevision || limit < 1 || limit > p.MaxPage {
		return nil, p.ErrInvalid
	}
	var out []Delivery
	err := v.db.View(func(tx *s.Tx) error {
		for _, k := range tx.Keys("inbox", "", s.Number(after), limit) {
			d, err := s.MustGet[Delivery](tx, "inbox", k)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return nil
	})
	return out, err
}

// ReceiveFrom seeks within one paired sender's messages. Both the cursor and
// the page bound are independent of traffic on every other conversation.
func (v *Vault) ReceiveFrom(id string, after uint64, limit int) ([]Delivery, error) {
	if !p.ValidID(id) || after > p.MaxRevision || limit < 1 || limit > p.MaxPage {
		return nil, p.ErrInvalid
	}
	var out []Delivery
	err := v.db.View(func(tx *s.Tx) error {
		now := v.now().Unix()
		c, err := active(tx, id, now)
		if err != nil {
			return err
		}
		if err := c.checkPair(tx, now); err != nil {
			return err
		}
		prefix := tx.Blind("chatInbox", id)
		for _, k := range tx.Keys("chatInbox", prefix, prefix+s.Number(after), limit) {
			seq, err := s.MustGet[uint64](tx, "chatInbox", k)
			if err != nil {
				return err
			}
			d, err := s.MustGet[Delivery](tx, "inbox", s.Number(seq))
			if err != nil {
				return err
			}
			if len(k) != len(prefix)+8 || d.From != id || d.Seq != seq || len(d.Records) != 0 {
				return p.ErrCorrupt
			}
			d.Seq = s.Seq(k)
			out = append(out, d)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Accept is a separate local decision. Only the exact selected IDs with the
// original sender's signature may enter long-term memory.
func (v *Vault) Accept(id string, ids []string) error {
	if !p.ValidID(id) || len(ids) < 1 || len(ids) > p.MaxAttachments {
		return p.ErrInvalid
	}
	return v.db.Update(func(tx *s.Tx) error {
		m, err := s.MustGet[savedMessage](tx, "seen", tx.Blind("seen", id))
		if err != nil {
			return err
		}
		d, err := s.MustGet[Delivery](tx, "inbox", s.Number(m.Seq))
		if err != nil {
			return err
		}
		peer, err := active(tx, d.From, v.now().Unix())
		if err != nil {
			return err
		}
		if !peer.Allow.Import || peer.Epoch != m.Epoch {
			return p.ErrAuth
		}
		for n, want := range ids {
			if slices.Contains(ids[:n], want) {
				return p.ErrConflict
			}
			i := slices.IndexFunc(d.Records, func(r p.Record) bool { return r.ID == want })
			if i < 0 {
				return p.ErrMissing
			}
			r := d.Records[i]
			if err := r.Verify(d.From, v.now().Unix()); err != nil {
				return err
			}
			if err := admit(tx, r, Links{}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (v *Vault) Consume(id string) error {
	if !p.ValidID(id) {
		return p.ErrInvalid
	}
	return v.db.Update(func(tx *s.Tx) error {
		key := tx.Blind("seen", id)
		m, err := s.MustGet[savedMessage](tx, "seen", key)
		if err != nil {
			return err
		}
		if m.Seq == 0 {
			return nil
		}
		if err := tx.Delete("inbox", s.Number(m.Seq)); err != nil {
			return err
		}
		if m.ChatSeq != 0 {
			if err := tx.Delete("chatInbox", tx.Blind("chatInbox", m.Receipt.From)+s.Number(m.ChatSeq)); err != nil {
				return err
			}
			m.ChatSeq = 0
		}
		if err := tx.Adjust("inbox", -1, 0); err != nil {
			return err
		}
		if err := tx.Adjust("inboxBytes", -m.Bytes, 0); err != nil {
			return err
		}
		if err := tx.Adjust("inboxBytes"+contactKey(tx, m.Receipt.From), -m.Bytes, 0); err != nil {
			return err
		}
		m.Seq = 0
		// Only remove the replay marker once the expiry sweep has fenced off
		// the corresponding timestamps, including after wall-clock rollback.
		if m.Expires == 0 {
			return dropSeen(tx, key, m)
		}
		return s.Put(tx, "seen", key, m)
	})
}
func dropSeen(tx *s.Tx, key string, m savedMessage) error {
	if err := tx.Adjust("seen", -1, 0); err != nil {
		return err
	}
	if err := tx.Adjust("seen"+contactKey(tx, m.Receipt.From), -1, 0); err != nil {
		return err
	}
	return tx.Delete("seen", key)
}

func expireSeen(tx *s.Tx, e expiry) error {
	key := tx.Blind("seen", e.ID)
	m, err := s.MustGet[savedMessage](tx, "seen", key)
	if err != nil {
		return err
	}
	if m.Expires != e.At {
		return p.ErrCorrupt
	}
	if m.Request {
		if err := tx.Delete("replies", tx.Blind("reply", requestRef(tx, e.ID))); err != nil {
			return err
		}
	}
	if m.Seq == 0 {
		return dropSeen(tx, key, m)
	}
	// Delivery expiry limits network acceptance. Unread inbox history remains.
	m.Expires = 0
	return s.Put(tx, "seen", key, m)
}
