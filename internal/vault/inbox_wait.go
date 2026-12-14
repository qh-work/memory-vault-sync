package vault

import (
	"context"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// A shared wake-up carries no sender, cursor or content. The database is the
// only source of deliveries, including when several commits share one wake-up.
func (v *Vault) watchInbox() <-chan struct{} {
	v.inboxMu.Lock()
	defer v.inboxMu.Unlock()
	if v.inboxChanged == nil {
		v.inboxChanged = make(chan struct{})
	}
	return v.inboxChanged
}

// Call only after a fresh inbox row and its receipt have committed.
func (v *Vault) notifyInbox() {
	v.inboxMu.Lock()
	defer v.inboxMu.Unlock()
	if v.inboxChanged != nil {
		close(v.inboxChanged)
		v.inboxChanged = nil
	}
}

// WaitActiveFrom waits for a local page from one paired contact. It neither
// polls a relay nor holds a transaction or policy lock while sleeping.
func (v *Vault) WaitActiveFrom(ctx context.Context, id string, after uint64, limit int, wait time.Duration) ([]Delivery, error) {
	if wait < time.Millisecond || wait > time.Minute {
		return nil, p.ErrInvalid
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	expired := false
	for {
		if ctx.Err() != nil {
			return nil, p.ErrOffline
		}
		// Subscribe before reading so a commit cannot fall between the
		// empty snapshot and the wait. Recheck access even on timeout.
		changed := v.watchInbox()
		page, err := v.ReceiveActiveFrom(id, after, limit)
		if ctx.Err() != nil {
			return nil, p.ErrOffline
		}
		if expired || err != nil || len(page) != 0 {
			return page, err
		}
		select {
		case <-ctx.Done():
			return nil, p.ErrOffline
		case <-timer.C:
			expired = true
		case <-changed:
		}
	}
}
