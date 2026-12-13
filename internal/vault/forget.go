package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func recordTerms(r p.Record, labels Labels) map[string]int {
	terms := tokens(r.Text, true)
	for _, label := range []string{labels.Topic, labels.Aka} {
		if label != "" {
			for term := range tokens(label, true) {
				terms[term] += 8
			}
		}
	}
	for _, tag := range r.Tags {
		for term := range tokens(tag, true) {
			terms[term] += 8
		}
	}
	return terms
}

// Sharing lets an operator inspect and cancel pending copies first. Once the
// oldest 32 are resolved, another call returns the next pending set.
func (v *Vault) Sharing(id string) ([]Progress, error) {
	if !p.ValidID(id) {
		return nil, p.ErrInvalid
	}
	var out []Progress
	err := v.db.View(func(tx *s.Tx) error {
		for _, key := range tx.Keys("shares", memoryKey(tx, id), "", 32) {
			packet, err := s.MustGet[string](tx, "shares", key)
			if err != nil {
				return err
			}
			j, err := loadJob(tx, packet)
			if err != nil {
				return err
			}
			out = append(out, j.Progress)
		}
		return nil
	})
	return out, err
}

// Cancel only stops future attempts. A previous transmission may already
// have reached an intermediary or the final recipient.
func (v *Vault) Cancel(id string) (Progress, error) {
	if !v.syncing.TryLock() {
		return Progress{}, p.ErrBusy
	}
	defer v.syncing.Unlock()
	var j job
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		j, err = loadJob(tx, id)
		return err
	})
	if err != nil {
		return Progress{}, err
	}
	if j.Packet == nil {
		return j.Progress, nil
	}
	j.State = "cancelled_unconfirmed"
	return v.commitAttempt(j, j.dueKey(), true)
}

// Forget removes searchable local content and its postings atomically. A
// minimal tombstone prevents stale imports and revoked corrections from
// silently resurrecting the original claim. This is logical deletion only.
func (v *Vault) Forget(id string) error {
	return v.db.Update(func(tx *s.Tx) error {
		g, err := relation(tx, id)
		if err != nil {
			return err
		}
		if g.Forgotten {
			return nil
		}
		key := memoryKey(tx, id)
		if len(tx.Keys("shares", key, "", 1)) > 0 {
			return p.ErrBusy
		}
		r, err := record(tx, id)
		if err != nil {
			return err
		}
		if hint := changeKey(tx, r, g.Seq); hint != "" {
			if err := tx.Delete("postings", hint); err != nil {
				return err
			}
		}
		if g.Topic != "" {
			key := topicKey(tx, g.Topic)
			head, ok, err := s.Get[topicHead](tx, "topics", key)
			if err != nil {
				return err
			}
			if ok && head.ID == id {
				if err := tx.Delete("topics", key); err != nil {
					return err
				}
			}
		}
		for word := range recordTerms(r, g.Labels) {
			prefix := tx.Blind("term", word)
			index := prefix + s.Number(^g.Seq)
			row, err := s.MustGet[posting](tx, "postings", index)
			if err != nil {
				return err
			}
			if row.ID != id {
				return p.ErrCorrupt
			}
			if err := tx.Delete("postings", index); err != nil {
				return err
			}
			if err := tx.Adjust("df"+prefix, -1, 0); err != nil {
				return err
			}
		}
		if err := tx.Delete("records", key); err != nil {
			return err
		}
		if err := tx.Adjust("memory", -1, 0); err != nil {
			return err
		}
		return s.Put(tx, "graph", key, graph{Forgotten: true, ReplacedBy: g.ReplacedBy})
	})
}
