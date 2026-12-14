package store

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestProtectionAndSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "vault.db")
	keyPath := filepath.Join(dir, "private", "unlock")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := GenerateKey(keyPath); !errors.Is(err, os.ErrExist) {
		t.Fatal("key overwrite", err)
	}
	key, err := Key(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	db, err := Open(path, key, true)
	if err != nil {
		t.Fatal(err)
	}
	id := db.Identity().ID
	const marker = "violet-private-synthetic-evidence"
	if err := db.Update(func(tx *Tx) error {
		if err := Put(tx, "notes", tx.Blind(marker), marker); err != nil {
			return err
		}
		if tx.Blind("ab", "c") == tx.Blind("a", "bc") {
			t.Fatal("ambiguous indexing")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, key, true); !errors.Is(err, os.ErrExist) {
		t.Fatal("database overwrite", err)
	}
	snapshot := filepath.Join(dir, "copy", "vault.db")
	if err := WriteNew(snapshot, db.snapshot); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(snapshot, db.snapshot); !errors.Is(err, os.ErrExist) {
		t.Fatal("snapshot overwrite")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, snapshot} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, needle := range [][]byte{[]byte(marker), key, []byte(id)} {
			if bytes.Contains(raw, needle) {
				t.Fatal("plaintext in database")
			}
		}
		wrong := make([]byte, 32)
		rand.Read(wrong)
		if _, err := Open(file, wrong, false); err != p.ErrAuth {
			t.Fatal("wrong key", err)
		}
		copy, err := Open(file, key, false)
		if err != nil {
			t.Fatal(err)
		}
		if copy.Identity().ID != id {
			t.Fatal("identity changed")
		}
		if err := copy.View(func(tx *Tx) error {
			val, err := MustGet[string](tx, "notes", tx.Blind(marker))
			if val != marker {
				t.Fatal("restoration mismatch")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		copy.Close()
	}
}

func TestAuthenticatedRowsAndRollback(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	db, err := Open(filepath.Join(t.TempDir(), "private", "vault.db"), key, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Update(func(tx *Tx) error {
		if err := tx.Adjust("limit", 1, 1); err != nil {
			return err
		}
		return tx.Adjust("limit", 1, 1)
	}); err != p.ErrCapacity {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *Tx) error {
		n, err := tx.Count("limit")
		if err != nil || n != 0 {
			t.Fatal("partial transaction")
		}
		if err := Put(tx, "notes", "one", "private"); err != nil {
			return err
		}
		b := tx.tx.Bucket([]byte("notes"))
		forged := bytes.Clone(b.Get([]byte("one")))
		if err := b.Put([]byte("two"), forged); err != nil {
			return err
		}
		forged[0] ^= 1
		return b.Put([]byte("one"), forged)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.View(func(tx *Tx) error {
		for _, k := range []string{"one", "two"} {
			if _, _, err := Get[string](tx, "notes", k); err != p.ErrCorrupt {
				t.Fatal("accepted changed data")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func TestPrivateFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "test.key")
	if err := GenerateKey(path); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := Key(path); err != p.ErrAuth {
			t.Fatal("insecure mode")
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, path+".link"); err != nil {
			t.Fatal(err)
		}
		if _, err := Key(path + ".link"); err != p.ErrAuth {
			t.Fatal("symbolic link")
		}
		if err := os.Link(path, path+".hard"); err != nil {
			t.Fatal(err)
		}
		if _, err := Key(path); err != p.ErrAuth {
			t.Fatal("hard link")
		}
	}
}

func TestStageRejectsSubstitutedTemporaryFile(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "state")
	tmp, err := stage(dest, ".staged-*", func(w io.Writer) error {
		_, err := io.WriteString(w, "original")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp.name, tmp.name+".held"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp.name, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tmp.installNew(dest); !errors.Is(err, p.ErrAuth) {
		t.Fatal("published a substituted temporary file", err)
	}
	if err := tmp.remove(); !errors.Is(err, p.ErrAuth) {
		t.Fatal("removed a substituted temporary file", err)
	}
	if got, err := os.ReadFile(tmp.name); err != nil || string(got) != "unrelated" {
		t.Fatal("unrelated file changed", err)
	}
}

func TestKeyFileRejectsInvalidStateWithoutALocalCard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "vault.db")
	key := make([]byte, 32)
	rand.Read(key)
	db, err := Open(path, key, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, size := range []int{0, maxKeyBytes + 1} {
		if err := db.keys.persist(make([]byte, size)); !errors.Is(err, p.ErrCorrupt) {
			t.Fatal("invalid key state size accepted", size, err)
		}
	}
	// Even a valid tag must not bypass the protocol's schedule validation.
	if err := db.keys.persist([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := Open(path, key, false); !errors.Is(err, p.ErrCorrupt) {
		if reopened != nil {
			reopened.Close()
		}
		t.Fatal("accepted malformed authenticated receive keys", err)
	}
}
