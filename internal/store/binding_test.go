package store

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestBindingAcrossOpens(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "live", "vault.db")
	key := make([]byte, 32)
	rand.Read(key)
	openDB := func(name string, create bool) *DB {
		t.Helper()
		db, err := Open(name, key, create)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	db := openDB(path, true)
	pin, err := db.Binding()
	if err != nil || pin.hasGeneration {
		t.Fatal("initial binding", err)
	}
	if err := db.Update(func(tx *Tx) error {
		return Put(tx, "notes", "sample", "a new note")
	}); err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(root, "copy", "vault.db")
	if err := WriteNew(snapshot, db.snapshot); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backups", "sample.vault")
	if err := db.Backup(archive); err != nil {
		t.Fatal(err)
	}
	if err := pin.Check(db); err != nil {
		t.Fatal("snapshot changed the bound handle", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := pin.Check(db); err == nil {
		t.Fatal("closed database accepted")
	}
	reopened := openDB(path, false)
	if err := pin.Check(reopened); err != nil {
		t.Fatal("ordinary write or reopen invalidated binding", err)
	}
	other := pin
	other.id = p.RandomID()
	if err := other.Check(reopened); !errors.Is(err, p.ErrAuth) {
		t.Fatal("accepted wrong local identity", err)
	}
	// Same path, identity and generation, different file. Close first so the
	// replacement is also possible on Windows.
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(snapshot, path); err != nil {
		t.Fatal(err)
	}
	if err := pin.Check(openDB(path, false)); !errors.Is(err, p.ErrAuth) {
		t.Fatal("accepted a separate copy", err)
	}
	restoredPath := filepath.Join(root, "restored", "vault.db")
	if id, err := Restore(restoredPath, archive, key); err != nil || id != pin.id {
		t.Fatal("restore did not retain identity", err)
	}
	restored := openDB(restoredPath, false)
	if err := pin.Check(restored); !errors.Is(err, p.ErrAuth) {
		t.Fatal("accepted restored profile", err)
	}
	fresh, err := restored.Binding()
	if err != nil || !fresh.hasGeneration {
		t.Fatal("missing restore generation", err)
	}
	// Isolate the generation comparison from the file identity check.
	if err := restored.Update(func(tx *Tx) error {
		return Put(tx, "local", "work-generation", p.RandomID())
	}); err != nil {
		t.Fatal(err)
	}
	if err := fresh.Check(restored); !errors.Is(err, p.ErrAuth) {
		t.Fatal("accepted changed generation", err)
	}
	if err := restored.Update(func(tx *Tx) error {
		return Put(tx, "local", "work-generation", "")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.Binding(); !errors.Is(err, p.ErrCorrupt) {
		t.Fatal("treated a malformed generation as absent", err)
	}
}

func TestOpenLockTimeoutIsBusy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "live", "vault.db")
	key := make([]byte, 32)
	rand.Read(key)
	holder, err := Open(path, key, true)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	start := time.Now()
	second, err := Open(path, key, false)
	if second != nil {
		second.Close()
	}
	// bbolt stops waiting up to one retry interval before the timeout.
	if !errors.Is(err, p.ErrBusy) || time.Since(start) < 800*time.Millisecond {
		t.Fatal("expected a real lock wait and busy", time.Since(start), err)
	}
}
