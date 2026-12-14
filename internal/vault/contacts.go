package vault

import (
	"slices"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

type Permissions struct {
	Send      bool `json:"send,omitzero"`
	Receive   bool `json:"receive,omitzero"`
	Share     bool `json:"share,omitzero"`
	Import    bool `json:"import,omitzero"`
	Relay     bool `json:"relay,omitzero"`
	Router    bool `json:"router,omitzero"`
	Introduce bool `json:"introduce,omitzero"`
}
type Peer struct {
	Card     p.Card      `json:"card"`
	Allow    Permissions `json:"allow"`
	Via      []string    `json:"via,omitempty"`
	Replicas int         `json:"replicas,omitzero"`
}
type contact struct {
	Peer
	Epoch   uint64
	Revoked bool
	Pair    *pairing `json:",omitempty"`
}

// A card is public contact data only. It never contains local permissions.
func (v *Vault) Card(endpoints []string) (p.Card, error) {
	return v.issueCard(endpoints, false)
}

// PairCard also advances a card at an unchanged address. An explicit renewal
// must be distinguishable from replaying the previous signed card.
func (v *Vault) PairCard(endpoints []string) (p.Card, error) {
	return v.issueCard(endpoints, true)
}

func (v *Vault) issueCard(endpoints []string, force bool) (p.Card, error) {
	var card p.Card
	err := v.db.Update(func(tx *s.Tx) error {
		prev, ok, err := s.Get[p.Card](tx, "local", "card")
		if err != nil {
			return err
		}
		now := v.now()
		if err := clockOK(tx, now.Unix()); err != nil {
			return err
		}
		if !force && ok && prev.Router == v.openRouting && slices.Equal(prev.Endpoints, endpoints) && prev.Expires > now.Unix()+p.MaxCardTTL/2 {
			card = prev
			return v.self.VerifyOwnCard(card, now.Unix())
		}
		// Leave room for multiple changes in the same second. A host
		// restoring an older backup normally overtakes cards issued after
		// that snapshot, without lowering anyone's existing replay floor.
		if now.Unix() < 1 || now.Unix() > p.MaxRevision/1024 || prev.Revision >= p.MaxRevision {
			return p.ErrCapacity
		}
		revision := max(prev.Revision+1, now.Unix()*1024)
		card, err = v.self.Advertise(endpoints, revision, now, v.openRouting)
		if err != nil {
			return err
		}
		return s.Put(tx, "local", "card", card)
	})
	return card, err
}

func contactKey(tx *s.Tx, id string) string { return tx.Blind("contact", id) }
func active(tx *s.Tx, id string, now int64) (contact, error) {
	c, ok, err := s.Get[contact](tx, "contacts", contactKey(tx, id))
	if err != nil {
		return contact{}, err
	}
	if !ok || c.Revoked || c.Card.ID != id {
		return contact{}, p.ErrAuth
	}
	if c.Card.Expires <= now {
		return contact{}, p.ErrExpired
	}
	return c, nil
}

func (v *Vault) Trust(expected string, peer Peer, restore bool) error {
	v.policy.Lock()
	defer v.policy.Unlock()
	now := v.now().Unix()
	if err := peer.Card.Verify(now); err != nil {
		return err
	}
	if expected != peer.Card.ID || expected == v.ID() {
		return p.ErrAuth
	}
	a := peer.Allow
	if a == (Permissions{}) || (a.Relay || a.Router) && len(peer.Card.Endpoints) == 0 || a.Share && !a.Send || a.Import && !a.Receive || a.Introduce && !a.Router ||
		peer.Replicas < 0 || peer.Replicas > min(3, len(peer.Via)) || len(peer.Via) > 16 || len(peer.Via) > 0 && !(a.Send || a.Receive) {
		return p.ErrInvalid
	}
	return v.db.Update(func(tx *s.Tx) error {
		for j, id := range peer.Via {
			if id == expected || id == v.ID() || slices.Contains(peer.Via[:j], id) {
				return p.ErrInvalid
			}
			r, err := active(tx, id, now)
			if err != nil {
				return err
			}
			if !r.Allow.Relay {
				return p.ErrAuth
			}
		}
		if _, err := forgetLearned(tx, v.ID(), expected); err != nil {
			return err
		}
		key := contactKey(tx, expected)
		old, ok, err := s.Get[contact](tx, "contacts", key)
		if err != nil {
			return err
		}
		epoch := uint64(1)
		if ok {
			if err := peer.Card.Replaces(old.Card); err != nil {
				return err
			}
			if old.Revoked && !restore {
				return p.ErrAuth
			}
			epoch = old.Epoch
			// A card refresh may resume old work only within the original
			// path. Adding a direct address to a relay-only pair would
			// otherwise expose a network address without changing Allow.
			newPath := old.Pair != nil && !old.Pair.accepts(peer.Card)
			if newPath || old.Allow != a || old.Replicas != peer.Replicas || !slices.Equal(old.Via, peer.Via) || old.Revoked {
				epoch++
			}
			if err := removeRouterIndex(tx, v.ID(), old); err != nil {
				return err
			}
		}
		c := contact{Peer: peer, Epoch: epoch}
		if old.Epoch == epoch {
			c.Pair = old.Pair
		}
		if err := s.Put(tx, "contacts", key, c); err != nil {
			return err
		}
		if err := updateSubscriptions(tx, old, c); err != nil {
			return err
		}
		if a.Router {
			if err := indexRouter(tx, v.ID(), c); err != nil {
				return err
			}
		}
		return nil
	})
}

func removeRouterIndex(tx *s.Tx, self string, c contact) error {
	if c.Allow.Router {
		return tx.Delete("routers", routerKey(tx, self, c.Card.ID))
	}
	return nil
}

func (v *Vault) Revoke(id string) error {
	v.policy.Lock()
	defer v.policy.Unlock()
	return v.db.Update(func(tx *s.Tx) error {
		key := contactKey(tx, id)
		c, ok, err := s.Get[contact](tx, "contacts", key)
		if err != nil {
			return err
		}
		if !ok {
			if !p.ValidID(id) {
				return p.ErrInvalid
			}
			saved, err := forgetLearned(tx, v.ID(), id)
			if err != nil {
				return err
			}
			if saved.ID == "" {
				return p.ErrMissing
			}
			c.Card = saved
		}
		return revokeContact(tx, c)
	})
}

func revokeContact(tx *s.Tx, c contact) error {
	if c.Revoked {
		return nil
	}
	if err := removeRouterIndex(tx, tx.LocalID(), c); err != nil {
		return err
	}
	if err := updateSubscriptions(tx, c, contact{}); err != nil {
		return err
	}
	c.Revoked = true
	c.Epoch++
	return s.Put(tx, "contacts", contactKey(tx, c.Card.ID), c)
}

func (v *Vault) Peer(id string) (Peer, error) {
	var c contact
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		c, err = active(tx, id, v.now().Unix())
		return err
	})
	return c.Peer, err
}
