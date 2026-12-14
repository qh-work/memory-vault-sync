package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/api"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

// Only an offline, named notes client can release its database lock between
// calls. Mail, operator operations and explicit state directories stay pinned.
type noteProfile struct {
	path, key string
	binding   s.Binding
	mu        sync.Mutex
	invalid   bool
}

func (n *noteProfile) create() (*s.DB, error) {
	key, err := s.Key(n.key)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return s.Open(n.path, key, true)
}

func (n *noteProfile) start(ctx context.Context, create bool) (err error) {
	// An exclusive key creation elects the initializer. A racing writer
	// may only wait for it, never repair a partially present profile.
	if create {
		state, statErr := os.Lstat(n.path)
		_, key := os.Lstat(n.key)
		missing := errors.Is(statErr, os.ErrNotExist)
		create = missing && errors.Is(key, os.ErrNotExist)
		if create {
			if err := createKey(n.path, n.key); err != nil {
				if !errors.Is(err, os.ErrExist) {
					return err
				}
				create = false
			}
		}
		// There is also a short window between file creation and bbolt
		// writing the initial pages. The store rejects empty files.
		if !create && (missing || statErr == nil && state.Size() == 0) {
			if err := waitForProfile(ctx, n.path); err != nil {
				return err
			}
		}
	}
	var db *s.DB
	if create {
		db, err = n.create()
	} else {
		db, err = s.OpenNotes(ctx, n.path, n.key)
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	if _, err = v.New(db, v.Options{}); err != nil {
		return err
	}
	n.binding, err = db.Binding()
	return err
}

func waitForProfile(ctx context.Context, path string) error {
	limit := time.Now().Add(time.Second)
	for {
		st, err := os.Lstat(path)
		if err == nil && st.Size() != 0 {
			return nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if time.Now().After(limit) {
			if err == nil {
				return p.ErrCorrupt
			}
			return os.ErrNotExist
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// The cleanup timer and the stdio loop both use this path. Losing a binding
// permanently retires the client. Contention is temporary and never a reason
// to fall back to a different file or create a new key.
func (n *noteProfile) acquire(ctx context.Context) (*v.Vault, func() error, error) {
	n.mu.Lock()
	if n.invalid {
		n.mu.Unlock()
		return nil, nil, p.ErrAuth
	}
	db, err := n.binding.Reopen(ctx, n.path, n.key)
	if err == nil {
		err = ctx.Err()
	}
	var local *v.Vault
	if err == nil {
		local, err = v.New(db, v.Options{})
	}
	if err == nil {
		return local, func() error {
			defer n.mu.Unlock()
			err := db.Close()
			n.invalid = err != nil
			return err
		}, nil
	}
	if db != nil {
		db.Close()
	}
	n.invalid = ctx.Err() == nil && !errors.Is(err, p.ErrBusy)
	n.mu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		err = p.ErrAuth
	}
	return nil, nil, err
}

func serveNotes(parent context.Context, c settings, path, mode string, in io.Reader, out io.Writer) error {
	n := noteProfile{path: path, key: c.key}
	if err := n.start(parent, c.create); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer func() {
		cancel()
		n.mu.Lock() // Wait for an in-flight transaction, never for an idle pipe.
		n.invalid = true
		n.mu.Unlock()
	}()
	local := api.Server{Access: c.access, Brief: c.brief, Notes: &api.NoteHost{Acquire: n.acquire}}
	done := make(chan error, 1)
	go func() { done <- local.Serve(ctx, in, out, mode == "mcp") }()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return err
		case <-ticker.C:
			// v.New retires expired receive keys even for idle note clients.
			_, release, err := n.acquire(ctx)
			if err == nil {
				err = release()
			}
			if err != nil && ctx.Err() == nil && !errors.Is(err, p.ErrBusy) {
				fmt.Fprintln(os.Stderr, "keys", p.Code(err))
				ticker.Stop()
			}
		}
	}
}
