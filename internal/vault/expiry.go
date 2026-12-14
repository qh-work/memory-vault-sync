package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

type expiry struct {
	Kind string
	ID   string
	At   int64
}

func (e expiry) key(tx *s.Tx) string {
	return s.Number(uint64(e.At)) + tx.Blind("expiry", e.Kind, e.ID)
}
func schedule(tx *s.Tx, e expiry) error { return s.Put(tx, "expiry", e.key(tx), e) }
func clockOK(tx *s.Tx, now int64) error {
	floor, _, err := s.Get[int64](tx, "local", "floor")
	if err != nil {
		return err
	}
	if now < floor {
		return p.ErrExpired
	}
	return nil
}

// Sweep walks a bounded prefix of the expiry tree. A monotonic floor prevents
// old packets from becoming acceptable again after their replay marker is gone.
func (v *Vault) Sweep(limit int) (int, error) {
	if limit < 1 || limit > 512 {
		return 0, p.ErrInvalid
	}
	if err := v.self.RetireKeys(v.now().Unix()); err != nil {
		return 0, err
	}
	// Avoid a writer transaction and its fsync for idle periodic passes.
	var due bool
	err := v.db.View(func(tx *s.Tx) error {
		now := v.now().Unix()
		if err := clockOK(tx, now); err != nil {
			return err
		}
		first := tx.Keys("expiry", "", "", 1)
		if len(first) > 0 {
			if len(first[0]) != 40 {
				return p.ErrCorrupt
			}
			due = s.Seq(first[0][:8]) <= uint64(now)
		}
		return nil
	})
	if err != nil || !due {
		return 0, err
	}
	count := 0
	err = v.db.Update(func(tx *s.Tx) error {
		now := v.now().Unix()
		if err := clockOK(tx, now); err != nil {
			return err
		}
		var floor int64
		for _, k := range tx.Keys("expiry", "", "", limit) {
			e, err := s.MustGet[expiry](tx, "expiry", k)
			if err != nil {
				return err
			}
			if k != e.key(tx) {
				return p.ErrCorrupt
			}
			if e.At > now {
				break
			}
			switch e.Kind {
			case "seen":
				err = expireSeen(tx, e)
			case "relay":
				err = expireSlot(tx, e)
			case "directory":
				err = expireCard(tx, e)
			case "proposal":
				err = expireProposal(tx, e)
			case "earlyVeto":
				err = expireVeto(tx, e)
			default:
				return p.ErrCorrupt
			}
			if err != nil {
				return err
			}
			if err := tx.Delete("expiry", k); err != nil {
				return err
			}
			count++
			floor = e.At
		}
		if count > 0 {
			return s.Put(tx, "local", "floor", floor)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}
