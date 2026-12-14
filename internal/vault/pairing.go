package vault

import (
	"net/netip"
	"regexp"
	"slices"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// Chat contains only host-selected routing choices and the pinned remote ID.
// Direct chats have a local listener. Relay chats have no listener at either end.
type Chat struct {
	ID    string
	Bind  string
	Scope link.Scope
	Via   string
}

type pairing struct {
	Chat
	RelayEpoch uint64
	Received   uint64
}

var chatName = regexp.MustCompile("^[a-z][a-z0-9_-]{0,23}$")

func ValidName(name string) bool {
	return chatName.MatchString(name) && name != "peer" && name != "local"
}

func (c Chat) allows(endpoint string) bool {
	a, err := netip.ParseAddrPort(endpoint)
	return err == nil && a.Port() != 0 && a.String() == endpoint && c.Scope.Allows(a.Addr())
}

func (c Chat) accepts(card p.Card) bool {
	if card.Router {
		return false
	}
	if c.Via != "" {
		return len(card.Endpoints) == 0
	}
	return len(card.Endpoints) == 1 && card.Endpoints[0] != c.Bind && c.allows(card.Endpoints[0])
}

func chatList(value string) []string {
	if value != "" {
		return []string{value}
	}
	return nil
}

// An invitation cannot add a relay or inherit a later grant to the same relay.
func (c Chat) route(tx *s.Tx, now int64) (uint64, error) {
	if err := clockOK(tx, now); err != nil {
		return 0, err
	}
	if c.Via == "" {
		if !c.allows(c.Bind) {
			return 0, p.ErrInvalid
		}
		return 0, nil
	}
	if c.Bind != "" || !p.ValidID(c.Via) || c.Via == c.ID || c.Via == tx.LocalID() {
		return 0, p.ErrInvalid
	}
	relay, err := active(tx, c.Via, now)
	if err != nil {
		return 0, err
	}
	if !relay.Allow.Relay || !slices.ContainsFunc(relay.Card.Endpoints, c.allows) {
		return 0, p.ErrAuth
	}
	return relay.Epoch, nil
}

func (c contact) checkPair(tx *s.Tx, now int64) error {
	if c.Pair == nil || c.Pair.ID != c.Card.ID || c.Allow != (Permissions{Send: true, Receive: true}) ||
		!slices.Equal(c.Via, chatList(c.Pair.Via)) || !c.Pair.accepts(c.Card) {
		return p.ErrAuth
	}
	epoch, err := c.Pair.route(tx, now)
	if err != nil {
		return err
	}
	if epoch != c.Pair.RelayEpoch {
		return p.ErrAuth
	}
	return nil
}

// preparePair runs both before the exchange and inside the commit. An empty
// ID can only preflight a new name. Renewal requires a known ID and the same
// active, text-only grant, even if the previous card has expired.
func preparePair(tx *s.Tx, name string, next *pairing, now int64) (contact, error) {
	if !ValidName(name) || next.ID != "" && !p.ValidID(next.ID) {
		return contact{}, p.ErrInvalid
	}
	if next.ID == tx.LocalID() {
		return contact{}, p.ErrAuth
	}
	epoch, err := next.route(tx, now)
	if err != nil {
		return contact{}, err
	}
	next.RelayEpoch = epoch
	id, named, err := s.Get[string](tx, "chats", tx.Blind("chat", name))
	if err != nil {
		return contact{}, err
	}
	if named && id != next.ID {
		return contact{}, p.ErrConflict
	}
	if next.ID == "" {
		return contact{}, nil
	}
	old, known, err := s.Get[contact](tx, "contacts", contactKey(tx, next.ID))
	if err != nil {
		return contact{}, err
	}
	if known && old.Revoked {
		return contact{}, p.ErrAuth
	}
	if known != named {
		return contact{}, p.ErrConflict
	}
	if known {
		if err := old.checkPair(tx, now); err != nil {
			return contact{}, err
		}
		if old.Pair.Scope != next.Scope || old.Pair.Via != next.Via {
			return contact{}, p.ErrConflict
		}
		next.Received = old.Pair.Received
	}
	return old, nil
}

func (v *Vault) CheckChat(name string, chat Chat) error {
	return v.db.View(func(tx *s.Tx) error {
		_, err := preparePair(tx, name, &pairing{Chat: chat}, v.now().Unix())
		return err
	})
}

// BindChat commits the alias, grant and mailbox subscription together. The
// caller authenticates the exchange. No grant is taken from its wire data.
func (v *Vault) BindChat(name string, chat Chat, card p.Card) error {
	v.policy.Lock()
	defer v.policy.Unlock()
	return v.db.Update(func(tx *s.Tx) error {
		now := v.now().Unix()
		if chat.ID == "" || chat.ID != card.ID {
			return p.ErrAuth
		}
		if err := card.Verify(now); err != nil {
			return err
		}
		next := &pairing{Chat: chat}
		old, err := preparePair(tx, name, next, now)
		if err != nil {
			return err
		}
		own, err := s.MustGet[p.Card](tx, "local", "card")
		if err != nil {
			return err
		}
		if err := v.self.VerifyOwnCard(own, now); err != nil {
			return err
		}
		if own.ID != tx.LocalID() || own.Router || !slices.Equal(own.Endpoints, chatList(chat.Bind)) || !chat.accepts(card) {
			return p.ErrAuth
		}
		if old.Pair != nil {
			if card.Revision <= old.Card.Revision || card.Expires < old.Card.Expires || card.Replaces(old.Card) != nil {
				return p.ErrConflict
			}
		}
		learned, err := forgetLearned(tx, tx.LocalID(), chat.ID)
		if err != nil {
			return err
		}
		if learned.ID != "" && card.Replaces(learned) != nil {
			return p.ErrConflict
		}
		c := contact{
			Peer:  Peer{Card: card, Allow: Permissions{Send: true, Receive: true}, Via: chatList(chat.Via)},
			Epoch: max(old.Epoch, 1), Pair: next,
		}
		if err := s.Put(tx, "contacts", contactKey(tx, chat.ID), c); err != nil {
			return err
		}
		if err := updateSubscriptions(tx, old, c); err != nil {
			return err
		}
		return s.Put(tx, "chats", tx.Blind("chat", name), chat.ID)
	})
}

func namedContact(tx *s.Tx, name string) (contact, error) {
	if !ValidName(name) {
		return contact{}, p.ErrInvalid
	}
	id, err := s.MustGet[string](tx, "chats", tx.Blind("chat", name))
	if err != nil {
		return contact{}, err
	}
	c, err := s.MustGet[contact](tx, "contacts", contactKey(tx, id))
	if err != nil {
		return contact{}, err
	}
	if c.Pair == nil || c.Pair.ID != id || c.Card.ID != id {
		return contact{}, p.ErrAuth
	}
	return c, nil
}

func (v *Vault) Chat(name string) (Chat, error) { return v.readChat(name, false) }

// RenewID exposes only the original identity pin for a host-requested renewal.
// An expired peer card can be replaced. Revoked or changed consent cannot.
func (v *Vault) RenewID(name string) (string, error) {
	chat, err := v.readChat(name, true)
	return chat.ID, err
}

func (v *Vault) readChat(name string, renew bool) (Chat, error) {
	var chat Chat
	err := v.db.View(func(tx *s.Tx) error {
		c, err := namedContact(tx, name)
		if err != nil {
			return err
		}
		if c.Revoked {
			return p.ErrAuth
		}
		now := v.now().Unix()
		if !renew && c.Card.Expires <= now {
			return p.ErrExpired
		}
		if err := c.checkPair(tx, now); err != nil {
			return err
		}
		chat = c.Pair.Chat
		return nil
	})
	return chat, err
}

// Keep the name reserved. A stale host configuration cannot silently start
// sending to someone else. Revocation works even if a card or relay expired.
func (v *Vault) Unpair(name string) error {
	v.policy.Lock()
	defer v.policy.Unlock()
	return v.db.Update(func(tx *s.Tx) error {
		c, err := namedContact(tx, name)
		if err != nil {
			return err
		}
		return revokeContact(tx, c)
	})
}
