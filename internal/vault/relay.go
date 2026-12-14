package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// Lane is a relay operator's finite grant for one directed pair. An endpoint
// must separately consent to sending, receiving and using this relay.
type Lane struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Until int64  `json:"until"`
	Items int64  `json:"items"`
	Bytes int64  `json:"bytes"`
}
type laneState struct {
	Lane
	Generation uint64
}
type slot struct {
	Header     p.Header
	Generation uint64
	Seq        uint64
	Body       *p.Packet
	Receipt    *p.Receipt
}

func laneKey(tx *s.Tx, from, to string) string { return tx.Blind("lane", from, to) }

func (v *Vault) SetLane(l Lane) error {
	if l.From == l.To || l.From == v.ID() || l.To == v.ID() || !p.ValidID(l.From) || !p.ValidID(l.To) {
		return p.ErrInvalid
	}
	now := v.now().Unix()
	if l.Until == 0 {
		if l.Items != 0 || l.Bytes != 0 {
			return p.ErrInvalid
		}
	} else if l.Until <= now || l.Until > now+90*86400 || l.Items < 1 || l.Items > 16384 || l.Bytes < relaySlotBytes+p.MinCiphertext || l.Bytes > 256<<20 {
		return p.ErrInvalid
	}
	return v.db.Update(func(tx *s.Tx) error {
		key := laneKey(tx, l.From, l.To)
		prev, exists, err := s.Get[laneState](tx, "lanes", key)
		if err != nil {
			return err
		}
		// Reopening a revoked or expired lane must not release its old queue.
		if l.Until == 0 && !exists {
			return nil
		}
		if exists && (prev.Until <= now || l.Until == 0) && prev.Until != 0 {
			prev.Generation++
		}
		return s.Put(tx, "lanes", key, laneState{l, prev.Generation})
	})
}
func lane(tx *s.Tx, from, to string, now int64) (laneState, error) {
	if err := clockOK(tx, now); err != nil {
		return laneState{}, err
	}
	l, ok, err := s.Get[laneState](tx, "lanes", laneKey(tx, from, to))
	if err != nil {
		return laneState{}, err
	}
	if !ok || l.Until <= now {
		return laneState{}, p.ErrAuth
	}
	return l, nil
}
func charge(tx *s.Tx, key string, items, size int64, l Lane) error {
	if err := tx.Adjust("relay", items, 65536); err != nil {
		return err
	}
	if err := tx.Adjust("relaybytes", size, 512<<20); err != nil {
		return err
	}
	if err := tx.Adjust("items"+key, items, l.Items); err != nil {
		return err
	}
	return tx.Adjust("bytes"+key, size, l.Bytes)
}

// Logical quota bytes, independent of base64 and database page overhead.
// A slot holds its metadata and exactly one fixed-size signature, first on
// the packet and then on the receipt. Confirmation releases only the cipher.
const relaySlotBytes = 1024 + int64(p.SignatureSize)

func (v *Vault) put(peer string, packet p.Packet) (p.Response, error) {
	if packet.From != peer {
		return p.Response{}, p.ErrAuth
	}
	if err := packet.Verify(v.now().Unix()); err != nil {
		return p.Response{}, err
	}
	id := packet.ID()
	var reply p.Response
	err := v.db.Update(func(tx *s.Tx) error {
		now := v.now().Unix()
		l, err := lane(tx, peer, packet.To, now)
		if err != nil {
			return err
		}
		if packet.Expires <= now || packet.Expires > l.Until {
			return p.ErrExpired
		}
		key := tx.Blind("slot", id)
		old, ok, err := s.Get[slot](tx, "slots", key)
		if err != nil {
			return err
		}
		if ok {
			if old.Header != packet.Header || old.Generation != l.Generation {
				return p.ErrConflict
			}
			reply = p.Response{Stored: true, Receipt: old.Receipt}
			return nil
		}
		group := laneKey(tx, peer, packet.To)
		if err := charge(tx, group, 1, relaySlotBytes+int64(len(packet.Cipher)), l.Lane); err != nil {
			return err
		}
		mailbox := tx.Blind("mailbox", packet.To)
		seq, _, err := s.Get[uint64](tx, "mailSequence", mailbox)
		if err != nil {
			return err
		}
		if seq >= p.MaxRevision {
			return p.ErrCapacity
		}
		seq++
		if err := s.Put(tx, "mailSequence", mailbox, seq); err != nil {
			return err
		}
		if err := s.Put(tx, "slots", key, slot{Header: packet.Header, Seq: seq, Generation: l.Generation, Body: &packet}); err != nil {
			return err
		}
		if err := s.Put(tx, "mail", mailbox+s.Number(seq), id); err != nil {
			return err
		}
		if err := schedule(tx, expiry{"relay", id, packet.Expires}); err != nil {
			return err
		}
		reply.Stored = true
		return nil
	})
	return reply, err
}

// Each recipient has one mailbox per relay, independent of sender count.
// The high-water mark bounds one rotation even under continuous arrivals.
// A request never selects another recipient or lists the relay's lanes.
func (v *Vault) fetch(to string, after, through uint64) (p.Response, error) {
	var reply p.Response
	err := v.db.View(func(tx *s.Tx) error {
		now := v.now().Unix()
		if err := clockOK(tx, now); err != nil {
			return err
		}
		key := tx.Blind("mailbox", to)
		high, _, err := s.Get[uint64](tx, "mailSequence", key)
		if err != nil {
			return err
		}
		if through == 0 || through > high {
			through = high
		}
		for i, k := range tx.Keys("mail", key, key+s.Number(after), p.MaxPage+1) {
			if len(k) != 40 {
				return p.ErrCorrupt
			}
			if s.Seq(k) > through {
				break
			}
			if i == p.MaxPage {
				reply.Through = through
				break
			}
			id, err := s.MustGet[string](tx, "mail", k)
			if err != nil {
				return err
			}
			msg, err := s.MustGet[slot](tx, "slots", tx.Blind("slot", id))
			if err != nil {
				return err
			}
			if msg.Body == nil || msg.Header != msg.Body.Header || msg.Header.To != to || s.Seq(k) != msg.Seq {
				return p.ErrCorrupt
			}
			reply.After = msg.Seq
			if msg.Header.Expires <= now {
				continue
			}
			l, err := lane(tx, msg.Header.From, to, now)
			if err == p.ErrAuth {
				continue
			}
			if err != nil {
				return err
			}
			if l.Generation != msg.Generation {
				continue
			}
			reply.Items = append(reply.Items, p.Item{Seq: msg.Seq, Packet: *msg.Body})
		}
		return nil
	})
	if err != nil {
		return p.Response{}, err
	}
	return reply, nil
}

func getSlot(tx *s.Tx, from, to, id string, now int64) (slot, error) {
	l, err := lane(tx, from, to, now)
	if err != nil {
		return slot{}, err
	}
	m, err := s.MustGet[slot](tx, "slots", tx.Blind("slot", id))
	if err != nil {
		return slot{}, err
	}
	if m.Header.From != from || m.Header.To != to || l.Generation != m.Generation {
		return slot{}, p.ErrMissing
	}
	if m.Header.Expires <= now {
		return slot{}, p.ErrExpired
	}
	return m, nil
}
func (v *Vault) check(from, to, id string) (p.Response, error) {
	var reply p.Response
	err := v.db.View(func(tx *s.Tx) error {
		m, err := getSlot(tx, from, to, id, v.now().Unix())
		if err != nil {
			return err
		}
		reply = p.Response{Stored: true, Receipt: m.Receipt}
		return nil
	})
	return reply, err
}

// Only the actual recipient can replace a queued ciphertext with a saved
// receipt. Repeated confirmation is a no-op, including after reply loss.
func (v *Vault) confirm(peer string, r p.Receipt) error {
	if peer != r.To {
		return p.ErrAuth
	}
	return v.db.Update(func(tx *s.Tx) error {
		now := v.now().Unix()
		m, err := getSlot(tx, r.From, peer, r.ID, now)
		if err != nil {
			return err
		}
		if err := r.Verify(r.ID, m.Header, now); err != nil {
			return err
		}
		if m.Receipt != nil {
			if r.Saved != m.Receipt.Saved {
				return p.ErrConflict
			}
			return nil
		}
		group := laneKey(tx, r.From, peer)
		if m.Body == nil {
			return p.ErrCorrupt
		}
		if err := charge(tx, group, 0, -int64(len(m.Body.Cipher)), Lane{}); err != nil {
			return err
		}
		if err := tx.Delete("mail", tx.Blind("mailbox", m.Header.To)+s.Number(m.Seq)); err != nil {
			return err
		}
		m.Body = nil
		m.Receipt = &r
		return s.Put(tx, "slots", tx.Blind("slot", r.ID), m)
	})
}
func expireSlot(tx *s.Tx, e expiry) error {
	key := tx.Blind("slot", e.ID)
	m, err := s.MustGet[slot](tx, "slots", key)
	if err != nil {
		return err
	}
	if m.Header.Expires != e.At {
		return p.ErrCorrupt
	}
	group := laneKey(tx, m.Header.From, m.Header.To)
	size := relaySlotBytes
	if m.Body != nil {
		size += int64(len(m.Body.Cipher))
		if err := tx.Delete("mail", tx.Blind("mailbox", m.Header.To)+s.Number(m.Seq)); err != nil {
			return err
		}
	}
	if err := charge(tx, group, -1, -size, Lane{}); err != nil {
		return err
	}
	return tx.Delete("slots", key)
}
