package vault

import (
	"cmp"
	"slices"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// Rendezvous hashing assigns an immutable subset within the explicitly
// permitted relay pool. Adding capacity only moves a fraction of new mail.
// Existing ciphertext is never moved to newly configured peers.
func placement(id string, pool []string, replicas int) []string {
	if replicas == 0 {
		replicas = min(2, len(pool))
	}
	if len(pool) <= replicas {
		return pool
	}
	ranked := slices.Clone(pool)
	scores := make(map[string]string, len(pool))
	for _, peer := range pool {
		scores[peer] = p.Digest([]byte("vault-placement/1\x00" + id + peer))
	}
	slices.SortFunc(ranked, func(a, b string) int { return cmp.Compare(scores[b], scores[a]) })
	return ranked[:replicas]
}

func queuePrefix(tx *s.Tx, to string) string { return tx.Blind("recipient", to) }

// There is one entry in the global schedule per pending destination. Its
// per-peer queue remains ordered by due time and local enqueue sequence.
func refreshHead(tx *s.Tx, to string, now int64, rotate bool) error {
	prefix := queuePrefix(tx, to)
	prior, ok, err := s.Get[[]byte](tx, "heads", prefix)
	if err != nil {
		return err
	}
	keys := tx.Keys("perPeer", prefix, "", 1)
	if len(keys) == 0 {
		if !ok {
			return p.ErrCorrupt
		}
		if err := tx.Delete("heads", prefix); err != nil {
			return err
		}
		return tx.Delete("due", string(prior))
	}
	if len(keys[0]) != 48 {
		return p.ErrCorrupt
	}
	when := max(s.Seq(keys[0][32:40]), uint64(now))
	if ok {
		if len(prior) != 16 {
			return p.ErrCorrupt
		}
		if !rotate && s.Seq(string(prior[:8])) <= when {
			return nil
		}
		if err := tx.Delete("due", string(prior)); err != nil {
			return err
		}
	}
	ticket, err := tx.Next("due")
	if err != nil {
		return err
	}
	key := s.Number(when) + s.Number(ticket)
	if err := s.Put(tx, "heads", prefix, []byte(key)); err != nil {
		return err
	}
	return s.Put(tx, "due", key, to)
}

// Read one due packet per peer before taking a second one from any peer.
// The cursor advances in the same transaction as each attempt's result.
func (v *Vault) due(limit int) ([]string, error) {
	var ids []string
	err := v.db.View(func(tx *s.Tx) error {
		now := uint64(v.now().Unix())
		var prefixes []string
		for _, k := range tx.Keys("due", "", "", limit) {
			if len(k) != 16 {
				return p.ErrCorrupt
			}
			if s.Seq(k[:8]) > now {
				break
			}
			to, err := s.MustGet[string](tx, "due", k)
			if err != nil {
				return err
			}
			prefixes = append(prefixes, queuePrefix(tx, to))
		}
		last := make(map[string]string, len(prefixes))
		for len(prefixes) > 0 && len(ids) < limit {
			active := prefixes[:0]
			for _, prefix := range prefixes {
				keys := tx.Keys("perPeer", prefix, last[prefix], 1)
				if len(keys) == 0 {
					continue
				}
				next := keys[0]
				if len(next) != 48 {
					return p.ErrCorrupt
				}
				if s.Seq(next[32:40]) > now {
					continue
				}
				id, err := s.MustGet[string](tx, "perPeer", next)
				if err != nil {
					return err
				}
				ids = append(ids, id)
				if len(ids) == limit {
					break
				}
				last[prefix] = next
				active = append(active, prefix)
			}
			prefixes = active
		}
		return nil
	})
	return ids, err
}
