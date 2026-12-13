package vault

import (
	"context"
	"slices"
	"sync"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

type pollTarget struct {
	Relay   string
	After   uint64
	Through uint64
	Idle    int
	Next    int64
}

// Subscriptions are ordered by descending card expiry. Checking the newest
// expiry takes one seek, even when a relay serves many local contacts.
func updateSubscriptions(tx *s.Tx, old, next contact) error {
	changed := map[string]string{}
	for i, c := range []contact{old, next} {
		if !c.Allow.Receive || c.Revoked {
			continue
		}
		for _, relay := range c.Via {
			key := tx.Blind("poll", relay)
			changed[key] = relay
			member := key + s.Number(uint64(p.MaxRevision-c.Card.Expires)) + contactKey(tx, c.Card.ID)
			if i == 0 {
				if err := tx.Delete("subscriptions", member); err != nil {
					return err
				}
			} else if err := s.Put(tx, "subscriptions", member, c.Card.Expires); err != nil {
				return err
			}
		}
	}
	for key, relay := range changed {
		if len(tx.Keys("subscriptions", key, "", 1)) == 0 {
			if err := tx.Delete("poll", key); err != nil {
				return err
			}
			continue
		}
		_, ok, err := s.Get[pollTarget](tx, "poll", key)
		if err != nil {
			return err
		}
		if !ok {
			if err := s.Put(tx, "poll", key, pollTarget{Relay: relay}); err != nil {
				return err
			}
		}
	}
	return nil
}

type SyncReport struct {
	Attempted   int  `json:"attempted"`
	Saved       int  `json:"saved"`
	Stored      int  `json:"stored"`
	Pending     int  `json:"pending"`
	Stopped     int  `json:"stopped"`
	Mailboxes   int  `json:"mailboxes"`
	Received    int  `json:"received"`
	Duplicates  int  `json:"duplicates"`
	Failures    int  `json:"failures"`
	Reclaimed   int  `json:"reclaimed"`
	Interrupted bool `json:"interrupted"`
}

func (v *Vault) poll(ctx context.Context, r *SyncReport, limit int, scheduled bool) error {
	v.policy.RLock()
	defer v.policy.RUnlock()
	var keys []string
	var rotate bool
	err := v.db.View(func(tx *s.Tx) error {
		after, _, err := s.Get[[]byte](tx, "local", "pollAfter")
		if err != nil {
			return err
		}
		keys = tx.Keys("poll", "", string(after), limit+1)
		if len(keys) == 0 && len(after) > 0 {
			keys = tx.Keys("poll", "", "", limit+1)
		}
		rotate = len(after) > 0 || len(keys) > limit
		keys = keys[:min(limit, len(keys))]
		return nil
	})
	if err != nil {
		return err
	}
	reports := make([]SyncReport, len(keys))
	failures := make([]error, len(keys))
	var workers sync.WaitGroup
	for i, key := range keys {
		workers.Go(func() { failures[i] = v.pollRelay(ctx, key, &reports[i], scheduled, "") })
	}
	workers.Wait()
	for i, result := range reports {
		r.Mailboxes += result.Mailboxes
		r.Received += result.Received
		r.Duplicates += result.Duplicates
		r.Failures += result.Failures
		if failures[i] != nil {
			return failures[i]
		}
	}
	if len(keys) == 0 || !rotate {
		return nil
	}
	return v.db.Update(func(tx *s.Tx) error {
		return s.Put(tx, "local", "pollAfter", []byte(keys[len(keys)-1]))
	})
}

func (v *Vault) pollRelay(ctx context.Context, key string, r *SyncReport, scheduled bool, only string) error {
	bucket, cursor := "poll", key
	var target pollTarget
	var relay contact
	var allowed bool
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		target, err = s.MustGet[pollTarget](tx, "poll", key)
		if err != nil {
			return err
		}
		if only != "" {
			// Never advance another contact's cursor or backoff. The relay
			// serves one shared mailbox, so leave unrelated mail unconfirmed.
			bucket, cursor = "chatPoll", tx.Blind("chatPoll", target.Relay, only)
			saved, ok, err := s.Get[pollTarget](tx, bucket, cursor)
			if err != nil {
				return err
			}
			if ok {
				if saved.Relay != target.Relay {
					return p.ErrCorrupt
				}
				target = saved
			} else {
				target = pollTarget{Relay: target.Relay}
			}
		}
		if scheduled && target.Next > v.now().Unix() {
			return nil
		}
		keys := tx.Keys("subscriptions", key, "", 1)
		if len(keys) == 0 {
			return p.ErrCorrupt
		}
		until, err := s.MustGet[int64](tx, "subscriptions", keys[0])
		if err != nil {
			return err
		}
		now := v.now().Unix()
		if until <= now {
			return nil
		}
		relay, err = active(tx, target.Relay, now)
		if err == p.ErrAuth || err == p.ErrExpired {
			return nil
		}
		if err != nil {
			return err
		}
		allowed = relay.Allow.Relay
		return nil
	})
	if err != nil || !allowed || ctx.Err() != nil {
		return err
	}
	previous := target
	persist := func(idle bool) error {
		if only == "" && ctx.Err() != nil {
			return nil
		}
		if scheduled && idle {
			target.Idle = min(target.Idle+1, 7)
			delay := min(int64(240), int64(5)<<(target.Idle-1))
			// Keyed, per-vault jitter prevents synchronized idle polls.
			target.Next = v.now().Unix() + delay + delay*int64(key[0])/1024
		} else if !idle {
			target.Idle = 0
			target.Next = 0
		}
		if previous == target {
			return nil
		}
		return v.db.Update(func(tx *s.Tx) error { return s.Put(tx, bucket, cursor, target) })
	}
	// While fetching and confirming, target marks only fully skipped pages.
	// Retain that boundary on a short chat timeout. Never skip the page in
	// progress. Back off scheduled checks only when no progress was made.
	interrupted := func() error { return persist(target.After == previous.After) }
	r.Mailboxes++
	var reply p.Response
	for page := 1; ; page++ {
		if ctx.Err() != nil {
			return interrupted()
		}
		reply, err = v.exchange(ctx, relay.Card, p.Request{Op: "fetch", After: target.After, Through: target.Through})
		if err != nil || !validPage(target, reply, v.ID()) {
			r.Failures++
			return interrupted()
		}
		if only == "" || page == 4 || reply.Through == 0 || slices.ContainsFunc(reply.Items, func(it p.Item) bool { return it.Packet.From == only }) {
			break
		}
		// Skip up to three unrelated pages within the same bounded pass.
		target.After, target.Through = reply.After, reply.Through
	}
	for _, item := range reply.Items {
		if ctx.Err() != nil {
			return interrupted()
		}
		if only != "" && item.Packet.From != only {
			continue
		}
		rec, fresh, err := v.save(item.Packet, target.Relay)
		if err != nil {
			r.Failures++
			continue
		}
		if fresh {
			r.Received++
		} else {
			r.Duplicates++
		}
		if _, err := v.exchange(ctx, relay.Card, p.Request{Op: "confirm", Receipt: &rec}); err != nil {
			r.Failures++
		}
	}
	if ctx.Err() != nil {
		return interrupted()
	}
	// Failed items remain unconfirmed. A fixed ceiling prevents new mail
	// from postponing their next attempt indefinitely.
	target.After, target.Through = reply.After, reply.Through
	if target.Through == 0 {
		target.After = 0
	}
	return persist(target.Through == 0 && r.Received+r.Duplicates == 0)
}

func validPage(t pollTarget, r p.Response, me string) bool {
	if len(r.Items) > p.MaxPage || r.After > p.MaxRevision || r.After != 0 && r.After <= t.After ||
		r.Through > p.MaxRevision || r.Through != 0 && (r.After == 0 || r.After >= r.Through) ||
		t.Through != 0 && (r.After > t.Through || r.Through != 0 && r.Through != t.Through) {
		return false
	}
	prev := t.After
	for _, item := range r.Items {
		if item.Seq <= prev || item.Seq > r.After || item.Packet.To != me {
			return false
		}
		prev = item.Seq
	}
	return true
}

// Sync executes one bounded pass. A process may explicitly schedule passes,
// but merely opening a database or recalling memory never starts a worker.
func (v *Vault) Sync(parent context.Context, limit int) (SyncReport, error) {
	return v.syncPass(parent, limit, false)
}

// Tick is the explicitly scheduled variant. It defers empty mailbox polls,
// while local outbox jobs keep their own independent retry deadlines.
func (v *Vault) Tick(parent context.Context, limit int) (SyncReport, error) {
	return v.syncPass(parent, limit, true)
}
func (v *Vault) syncPass(parent context.Context, limit int, scheduled bool) (SyncReport, error) {
	if limit < 1 || limit > 64 {
		return SyncReport{}, p.ErrInvalid
	}
	if v.network == nil {
		return SyncReport{}, p.ErrOffline
	}
	if !v.syncing.TryLock() {
		return SyncReport{}, p.ErrBusy
	}
	defer v.syncing.Unlock()
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	var r SyncReport
	count, err := v.Sweep(128)
	if err != nil {
		return r, err
	}
	r.Reclaimed = count
	ids, err := v.due(limit)
	if err != nil {
		return r, err
	}

	// Reserve incoming capacity independently so a dead destination cannot
	// prevent retrieval of a stored message on an unrelated lane.
	var incoming SyncReport
	var pollErr error
	var group sync.WaitGroup
	group.Go(func() { pollErr = v.poll(ctx, &incoming, min(limit, 4), scheduled) })
	type outcome struct {
		state string
		err   error
	}
	outcomes := make([]outcome, len(ids))
	jobs := make(chan int, len(ids))
	for i := range ids {
		jobs <- i
	}
	close(jobs)
	for range min(8, len(ids)) {
		group.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				progress, err := v.attempt(ctx, ids[i])
				outcomes[i] = outcome{progress.State, err}
			}
		})
	}
	group.Wait()
	r.Mailboxes, r.Received, r.Duplicates, r.Failures = incoming.Mailboxes, incoming.Received, incoming.Duplicates, incoming.Failures
	r.Interrupted = ctx.Err() != nil
	for _, o := range outcomes {
		if o.err != nil {
			return r, o.err
		}
		if o.state == "" {
			continue
		}
		r.Attempted++
		switch o.state {
		case "saved":
			r.Saved++
		case "stored":
			r.Stored++
		case "queued":
			r.Pending++
		default:
			r.Stopped++
		}
	}
	return r, pollErr
}
