package store

import (
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	bolterrors "go.etcd.io/bbolt/errors"
)

// Binding pins a live profile across short opens without keeping its keys or lock.
// A restore preserves the signing identity but changes the work generation.
type Binding struct {
	file          os.FileInfo
	id            string
	generation    string
	hasGeneration bool
}

// Binding reads the descriptor bbolt actually locked. A pathname alone can
// refer to a different file by the time the lock has been acquired.
func (d *DB) Binding() (Binding, error) {
	if d == nil || d.file == nil {
		return Binding{}, p.ErrAuth
	}
	var b Binding
	err := d.View(func(tx *Tx) error {
		info, err := d.file.Stat()
		if err != nil {
			return err
		}
		current, err := SecureFile(d.file.Name())
		if err != nil || !privateFile(info, d.file) || !os.SameFile(info, current) {
			return p.ErrAuth
		}
		generation, ok, err := Get[string](tx, "local", "work-generation")
		if err != nil {
			return err
		}
		if ok && !p.ValidID(generation) {
			return p.ErrCorrupt
		}
		b = Binding{file: info, id: tx.LocalID(), generation: generation, hasGeneration: ok}
		return nil
	})
	if err != nil {
		return Binding{}, err
	}
	return b, nil
}

// Check must precede any use of the reopened profile under the same lock.
func (b Binding) Check(d *DB) error {
	current, err := d.Binding()
	if err != nil {
		return err
	}
	if b.id != current.id || b.hasGeneration != current.hasGeneration ||
		b.generation != current.generation || !os.SameFile(b.file, current.file) {
		return p.ErrAuth
	}
	return nil
}

// Reopen requires the same binding on every call after the first.
func (b Binding) Reopen(ctx context.Context, path, keyFile string) (*DB, error) {
	db, err := OpenNotes(ctx, path, keyFile)
	if err != nil {
		return nil, err
	}
	if err := b.Check(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// OpenNotes retries only acquisition of the exclusive file lock. bbolt's fixed
// 50 ms retry synchronizes a burst of clients on sub-millisecond reads. Start
// with a shorter, randomized delay, backing off for long-running operators.
// An operation that might have committed is never retried here.
func OpenNotes(ctx context.Context, path, keyFile string) (*DB, error) {
	deadline := time.Now().Add(time.Second)
	for delay := time.Millisecond; ; delay = min(delay*2, 32*time.Millisecond) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key, err := Key(keyFile)
		if err != nil {
			return nil, err
		}
		db, err := open(path, key, openOptions{tryLock: true})
		clear(key)
		if !errors.Is(err, bolterrors.ErrTimeout) {
			return db, err
		}
		wait := delay/2 + rand.N(delay)
		if time.Until(deadline) < wait {
			return nil, p.ErrBusy
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}
