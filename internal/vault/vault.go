// Package vault implements local memory and reliable encrypted agent mail.
// A caller explicitly supplies the transport and decides when to use it.
package vault

import (
	"context"
	"errors"
	"regexp"
	"sync"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

type Transport interface {
	Exchange(context.Context, p.Card, p.Request) (p.Response, error)
}

type Options struct {
	Transport Transport
	Clock     func() time.Time
	// Zero disables serving public discovery. All other roles require explicit grants.
	DirectoryLimit int64
	OpenRouting    bool
}

type Vault struct {
	db             *s.DB
	self           *p.Identity
	now            func() time.Time
	network        Transport
	directoryLimit int64
	openRouting    bool
	policy         sync.RWMutex
	syncing        sync.Mutex
	refreshing     sync.Mutex
	inboxMu        sync.Mutex
	inboxChanged   chan struct{}
}

func New(db *s.DB, options Options) (*Vault, error) {
	if options.OpenRouting && options.DirectoryLimit == 0 || options.DirectoryLimit < 0 || options.DirectoryLimit > 1_000_000 {
		return nil, p.ErrInvalid
	}
	if options.Clock == nil {
		options.Clock = time.Now
	}
	if err := db.Identity().RetireKeys(options.Clock().Unix()); err != nil {
		return nil, err
	}
	return &Vault{db: db, self: db.Identity(), now: options.Clock, network: options.Transport, directoryLimit: options.DirectoryLimit, openRouting: options.OpenRouting}, nil
}

func (v *Vault) ID() string { return v.self.ID }

type Status struct {
	ID             string `json:"id"`
	Version        string `json:"version"`
	Memories       int64  `json:"memories"`
	Inbox          int64  `json:"inbox"`
	Pending        int64  `json:"pending"`
	RelayEntries   int64  `json:"relay_entries"`
	RelayBytes     int64  `json:"relay_bytes"`
	LearnedRoutes  int64  `json:"learned_routes"`
	PublishedCards int64  `json:"published_cards"`
}

func (v *Vault) Status() (Status, error) {
	st := Status{ID: v.ID(), Version: p.Version}
	err := v.db.View(func(tx *s.Tx) error {
		for k, dst := range map[string]*int64{
			"memory": &st.Memories, "inbox": &st.Inbox, "pending": &st.Pending,
			"relay": &st.RelayEntries, "relaybytes": &st.RelayBytes, "learned": &st.LearnedRoutes, "directory": &st.PublishedCards,
		} {
			val, err := tx.Count(k)
			if err != nil {
				return err
			}
			*dst = val
		}
		return nil
	})
	return st, err
}

type result struct {
	Digest string
	ID     string
}

var requestID = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,96}$`)

// The idempotency marker and effect share one fsynced write transaction.
// Only a digest of the typed, canonical input is retained, under encryption.
func once(tx *s.Tx, op, request string, input any, apply func() (string, error)) (string, error) {
	if !requestID.MatchString(request) {
		return "", p.ErrInvalid
	}
	b, err := p.Encode(input)
	if err != nil {
		return "", err
	}
	hash := p.Digest(append([]byte(op+"\x00"), b...))
	key := tx.Blind("request", request)
	old, ok, err := s.Get[result](tx, "results", key)
	if err != nil {
		return "", err
	}
	if ok {
		if old.Digest != hash {
			return "", p.ErrConflict
		}
		return old.ID, nil
	}
	id, err := apply()
	if err != nil {
		return "", err
	}
	return id, s.Put(tx, "results", key, result{hash, id})
}

func (v *Vault) exchange(ctx context.Context, c p.Card, req p.Request) (p.Response, error) {
	if v.network == nil {
		return p.Response{}, p.ErrOffline
	}
	reply, err := v.network.Exchange(ctx, c, req)
	if err != nil {
		return p.Response{}, err
	}
	if reply.Error != "" {
		for _, cause := range []error{p.ErrAuth, p.ErrBusy, p.ErrCapacity, p.ErrMissing, p.ErrInvalid, p.ErrExpired, p.ErrConflict} {
			if reply.Error == cause.Error() {
				return p.Response{}, cause
			}
		}
		return p.Response{}, p.ErrOffline
	}
	return reply, nil
}

func missing(err error) bool { return errors.Is(err, p.ErrMissing) }
