package vault

import (
	"context"
	"net/netip"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// A join is deliberately separate from publication, messaging and local
// consent. Only a direct authenticated exchange can add a learned router.
// Neither a third-party hint nor a signed directory entry can add one.
func (v *Vault) Join(ctx context.Context) (Lookup, error) {
	if !v.openRouting {
		return Lookup{}, p.ErrAuth
	}
	return v.routes(ctx, v.ID(), 0, 1, true)
}

func (v *Vault) joinPeer(peer string, c p.Card) (p.Response, error) {
	if !v.openRouting || peer != c.ID || !c.Router {
		return p.Response{}, p.ErrAuth
	}
	var self p.Card
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		self, err = s.MustGet[p.Card](tx, "local", "card")
		return err
	})
	if err != nil {
		return p.Response{}, err
	}
	if !self.Router || v.self.VerifyOwnCard(self, v.now().Unix()) != nil {
		return p.Response{}, p.ErrExpired
	}
	admitted, err := v.learn(c)
	if err != nil {
		return p.Response{}, err
	}
	r, err := v.find(peer)
	if err != nil {
		return p.Response{}, err
	}
	r.Router = &self
	r.Admitted = admitted
	return r, nil
}

func forgetLearned(tx *s.Tx, me, other string) (p.Card, error) {
	key := routerKey(tx, me, other)
	prev, ok, err := s.Get[p.Card](tx, "learned", key)
	if err != nil || !ok {
		return prev, err
	}
	if err := tx.Delete("routeFailures", key); err != nil {
		return p.Card{}, err
	}
	if err := tx.Delete("learned", key); err != nil {
		return p.Card{}, err
	}
	return prev, tx.Adjust("learned", -1, 0)
}

// Limit concentration from a single public network in each XOR bucket.
// Private lab and loopback scopes cannot demonstrate Internet diversity.
func group(c p.Card) netip.Prefix {
	a, err := netip.ParseAddrPort(c.Endpoints[0])
	if err != nil || a.Addr().IsLoopback() || a.Addr().IsPrivate() {
		return netip.Prefix{}
	}
	size := 24
	if a.Addr().Is6() {
		size = 48
	}
	return netip.PrefixFrom(a.Addr(), size).Masked()
}

func (v *Vault) learn(c p.Card) (bool, error) {
	now := v.now().Unix()
	if !v.openRouting || !c.Router || c.ID == v.ID() {
		return false, p.ErrAuth
	}
	if err := c.Verify(now); err != nil {
		return false, err
	}
	admitted := false
	err := v.db.Update(func(tx *s.Tx) error {
		if err := clockOK(tx, now); err != nil {
			return err
		}
		contact, ok, err := s.Get[contact](tx, "contacts", contactKey(tx, c.ID))
		if err != nil {
			return err
		}
		if ok {
			if contact.Revoked || !contact.Allow.Router {
				return p.ErrAuth
			}
			if err := c.Replaces(contact.Card); err != nil {
				return err
			}
			admitted = contact.Allow.Introduce
			return nil
		}
		key := routerKey(tx, v.ID(), c.ID)
		rangeKey := group(c)
		count, similar := 0, 0
		var prior bool
		for _, k := range tx.Keys("learned", key[:1], "", bucketSize) {
			old, err := s.MustGet[p.Card](tx, "learned", k)
			if err != nil {
				return err
			}
			if old.ID == c.ID {
				if err := c.Replaces(old); err != nil {
					return err
				}
				prior = true
				if old.Revision == c.Revision {
					admitted = true
					return tx.Delete("routeFailures", key)
				}
				continue
			}
			if old.Expires <= now {
				if _, err := forgetLearned(tx, v.ID(), old.ID); err != nil {
					return err
				}
				continue
			}
			if rangeKey.IsValid() && rangeKey == group(old) {
				similar++
			}
			count++
		}
		if count >= bucketSize || similar >= 2 {
			return nil
		}
		if !prior {
			if err := tx.Adjust("learned", 1, 256*bucketSize); err != nil {
				return err
			}
		}
		admitted = true
		if err := tx.Delete("routeFailures", key); err != nil {
			return err
		}
		return s.Put(tx, "learned", key, c)
	})
	return admitted, err
}
