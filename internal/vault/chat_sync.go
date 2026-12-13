package vault

import (
	"context"
	"sync"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// SyncChat is deliberately narrower than Sync. It cannot flush another
// destination's outbox, poll an unrelated relay, or confirm another sender's
// mail. An inbound-only call never retries even this contact's outbox.
func (v *Vault) SyncChat(ctx context.Context, id string, scheduled, inboundOnly bool) error {
	if v.network == nil {
		return p.ErrOffline
	}
	if !v.syncing.TryLock() {
		return p.ErrBusy
	}
	defer v.syncing.Unlock()
	if _, err := v.Sweep(64); err != nil {
		return err
	}
	var sending sync.WaitGroup
	var sendErr error
	err := func() error {
		v.policy.RLock()
		defer v.policy.RUnlock()
		var ids []string
		var poll string
		if err := v.db.View(func(tx *s.Tx) error {
			now := v.now().Unix()
			c, err := active(tx, id, now)
			if err != nil {
				return err
			}
			if err := c.checkPair(tx, now); err != nil {
				return err
			}
			if c.Pair.Via != "" {
				poll = tx.Blind("poll", c.Pair.Via)
			}
			if inboundOnly {
				return nil
			}
			for _, k := range tx.Keys("perPeer", queuePrefix(tx, id), "", 8) {
				if len(k) != 48 {
					return p.ErrCorrupt
				}
				if s.Seq(k[32:40]) > uint64(now) {
					break
				}
				message, err := s.MustGet[string](tx, "perPeer", k)
				if err != nil {
					return err
				}
				job, err := loadJob(tx, message)
				if err != nil {
					return err
				}
				if job.To != id || job.ID != message {
					return p.ErrCorrupt
				}
				ids = append(ids, message)
			}
			return nil
		}); err != nil {
			return err
		}
		// A slow mailbox must not spend the entire deadline before the
		// outbox gets its turn. Keep one sender and the same eight-job bound.
		if len(ids) > 0 {
			sending.Go(func() {
				for _, msg := range ids {
					if ctx.Err() != nil {
						return
					}
					if _, err := v.attempt(ctx, msg); err != nil {
						sendErr = err
						return
					}
				}
			})
		}
		if poll != "" {
			var report SyncReport
			if err := v.pollRelay(ctx, poll, &report, scheduled, id); err != nil {
				return err
			}
			if inboundOnly && (report.Failures > 0 || ctx.Err() != nil) {
				return p.ErrOffline
			}
		}
		return nil
	}()
	// Each attempt acquires its own policy lock. Join only after releasing
	// the poller's read lock so a waiting revocation can proceed.
	sending.Wait()
	if err != nil {
		return err
	}
	return sendErr
}
