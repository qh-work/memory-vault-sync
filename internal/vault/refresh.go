package vault

import (
	"bytes"
	"context"
	"sync"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

type RefreshReport struct {
	Checked int `json:"checked"`
	Live    int `json:"live"`
	Failed  int `json:"failed"`
	Evicted int `json:"evicted"`
}

// Refresh only probes volunteer routes that were already admitted. A
// persistent cursor rotates through the bounded local table. A manually
// pinned router, contact or mailbox grant cannot be rewritten by this path.
func (v *Vault) Refresh(ctx context.Context) (RefreshReport, error) {
	var r RefreshReport
	if !v.openRouting {
		return r, p.ErrAuth
	}
	if v.network == nil {
		return r, p.ErrOffline
	}
	if !v.refreshing.TryLock() {
		return r, p.ErrBusy
	}
	defer v.refreshing.Unlock()
	v.policy.RLock()
	defer v.policy.RUnlock()
	var own p.Card
	var cards []p.Card
	var end string
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		own, err = s.MustGet[p.Card](tx, "local", "card")
		if err != nil {
			return err
		}
		if !own.Router {
			return p.ErrAuth
		}
		if err := v.self.VerifyOwnCard(own, v.now().Unix()); err != nil {
			return err
		}
		cursor, _, err := s.Get[[]byte](tx, "local", "refreshAfter")
		if err != nil {
			return err
		}
		keys := tx.Keys("learned", "", string(cursor), bucketSize)
		if len(keys) == 0 && len(cursor) > 0 {
			keys = tx.Keys("learned", "", "", bucketSize)
		}
		for _, k := range keys {
			c, err := s.MustGet[p.Card](tx, "learned", k)
			if err != nil {
				return err
			}
			cards = append(cards, c)
			end = k
		}
		return nil
	})
	if err != nil || len(cards) == 0 {
		return r, err
	}
	response := make([]*p.Card, len(cards))
	var probes sync.WaitGroup
	for i, c := range cards {
		probes.Go(func() {
			if c.Expires <= v.now().Unix() {
				return
			}
			call, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			reply, err := v.exchange(call, c, p.Request{Op: "join", Card: &own})
			other := reply.Router
			if err == nil && other != nil && other.Router && other.Replaces(c) == nil && other.Verify(v.now().Unix()) == nil {
				response[i] = other
			}
		})
	}
	probes.Wait()
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	for i, c := range cards {
		r.Checked++
		if response[i] != nil {
			admitted, err := v.learn(*response[i])
			if err != nil && err != p.ErrConflict && err != p.ErrExpired {
				return r, err
			}
			if admitted {
				r.Live++
				continue
			}
		}
		r.Failed++
		err := v.db.Update(func(tx *s.Tx) error {
			key := routerKey(tx, v.ID(), c.ID)
			current, ok, err := s.Get[p.Card](tx, "learned", key)
			if err != nil || !ok {
				return err
			}
			if !bytes.Equal(current.Signature, c.Signature) {
				return nil
			}
			failures, _, err := s.Get[int](tx, "routeFailures", key)
			if err != nil {
				return err
			}
			if failures < 2 && current.Expires > v.now().Unix() {
				return s.Put(tx, "routeFailures", key, failures+1)
			}
			if _, err := forgetLearned(tx, v.ID(), c.ID); err != nil {
				return err
			}
			r.Evicted++
			return nil
		})
		if err != nil {
			return r, err
		}
	}
	return r, v.db.Update(func(tx *s.Tx) error { return s.Put(tx, "local", "refreshAfter", []byte(end)) })
}
