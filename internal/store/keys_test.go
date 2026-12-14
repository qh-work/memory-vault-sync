package store_test

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
	"golang.org/x/crypto/chacha20poly1305"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func randomKey() []byte {
	key := make([]byte, 32)
	rand.Read(key)
	return key
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	check(t, err)
	return b
}

func absent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected no file", path, err)
	}
}

func profile(t *testing.T, path string, key []byte, now *time.Time, create bool) (*s.DB, *v.Vault) {
	t.Helper()
	d, err := s.Open(path, key, create)
	check(t, err)
	t.Cleanup(func() { check(t, d.Close()) })
	vault, err := v.New(d, v.Options{Clock: func() time.Time { return *now }})
	check(t, err)
	return d, vault
}

func packet(t *testing.T, card p.Card, when time.Time) p.Packet {
	t.Helper()
	sender, err := p.NewIdentity(randomKey())
	check(t, err)
	msg, err := sender.Seal(card, p.Content{Text: "synthetic mail"}, p.MaxTTL, when)
	check(t, err)
	return msg
}

func decrypt(t *testing.T, db *s.DB, msg p.Packet, now time.Time) {
	t.Helper()
	content, err := db.Identity().Open(msg, now.Unix())
	check(t, err)
	if content.Text != "synthetic mail" {
		t.Fatal("wrong message")
	}
}

func TestReceiveKeysSurviveRestartButNotRestore(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "live", "vault.db")
	dest := filepath.Join(root, "recovered", "vault.db")
	backup := filepath.Join(root, "archives", "copy.vault")
	key, now := randomKey(), time.Unix(1800000000, 0)
	db, live := profile(t, path, key, &now, true)
	absent(t, path+".keys")
	if err := db.Backup(path + ".keys"); err == nil {
		t.Fatal("backup used the reserved key path")
	}
	card, err := live.Card([]string{"127.0.0.1:1234"})
	check(t, err)
	msg := packet(t, card, now)
	check(t, db.Backup(backup))
	check(t, db.Close())

	// Check the independent encryption domain and snapshot boundary directly.
	const magic = "MemoryVault-Backup\x00\x02"
	archive := read(t, backup)
	if !bytes.HasPrefix(archive, []byte(magic)) {
		t.Fatal("wrong archive format")
	}
	_, err = s.SecureFile(path + ".keys")
	check(t, err)
	file := read(t, path+".keys")
	salt := archive[len(magic) : len(magic)+32]
	derived, err := hkdf.Key(sha256.New, key, salt, "peer-vault-db/2/box-keys", 32)
	check(t, err)
	seal, err := chacha20poly1305.NewX(derived)
	check(t, err)
	n := seal.NonceSize()
	raw, err := seal.Open(nil, file[:n], file[n:], []byte("peer-vault-db/2/box-keys\x00"+card.ID))
	check(t, err)
	defer clear(raw)
	if len(raw) < 32 || len(raw) > 1024 || bytes.Contains(file, key) || bytes.Contains(file, raw) ||
		bytes.Contains(archive, file) || bytes.Contains(archive, raw[len(raw)-32:]) {
		t.Fatal("receive keys leaked or outside their size bound")
	}

	db, live = profile(t, path, key, &now, false)
	decrypt(t, db, msg, now)
	again, err := live.Card(card.Endpoints)
	check(t, err)
	if !reflect.DeepEqual(again, card) {
		t.Fatal("restart discarded the live card")
	}
	// Contacts may have seen more recent cards than this archive contains.
	for range 2 {
		again, err = live.PairCard(card.Endpoints)
		check(t, err)
	}
	now = now.Add(2 * time.Second)
	check(t, db.Close())
	id, err := s.Restore(dest, backup, key)
	check(t, err)
	if id != card.ID {
		t.Fatal("restore changed signing identity")
	}
	db, restored := profile(t, dest, key, &now, false)
	absent(t, dest+".keys")
	check(t, db.View(func(tx *s.Tx) error {
		saved, err := s.MustGet[p.Card](tx, "local", "card")
		marker := p.Card{Address: p.Address{Revision: card.Revision}}
		if err == nil && (!saved.SameAddress(marker) || len(saved.Signature) != 0) {
			t.Fatal("restored more than the previous revision")
		}
		return err
	}))
	replacement, err := restored.Card(card.Endpoints)
	check(t, err)
	if replacement.ID != card.ID || replacement.Revision <= again.Revision || bytes.Equal(replacement.Box, card.Box) {
		t.Fatal("restore reused a card or its receive keys")
	}
	check(t, replacement.Replaces(again))
	if _, err := db.Identity().Open(msg, now.Unix()); !errors.Is(err, p.ErrAuth) {
		t.Fatal("restored profile decrypted old ciphertext", err)
	}
	decrypt(t, db, packet(t, replacement, now), now)
}

func TestReceiveKeyRotationAndRetirement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "vault.db")
	key, start := randomKey(), time.Unix(1800000000, 0)
	now := start
	db, live := profile(t, path, key, &now, true)
	card, err := live.Card(nil)
	check(t, err)
	old := read(t, path+".keys")
	// Mail created with an older card can still be in flight at rotation.
	msg := packet(t, card, now.Add(17*24*time.Hour))
	now = now.Add(20 * 24 * time.Hour)
	next, err := live.Card(nil)
	check(t, err)
	check(t, db.Close())
	rotated := read(t, path+".keys")
	if next.Revision <= card.Revision || bytes.Equal(old, rotated) {
		t.Fatal("key schedule did not rotate")
	}
	check(t, os.WriteFile(path+".keys", old, 0600))
	if bad, err := s.Open(path, key, false); err == nil {
		bad.Close()
		t.Fatal("accepted a stale authenticated schedule missing published keys")
	}
	check(t, os.WriteFile(path+".keys", rotated, 0600))
	db, live = profile(t, path, key, &now, false)
	decrypt(t, db, msg, now)
	now = now.Add(90 * 24 * time.Hour)
	_, err = live.Sweep(1)
	check(t, err)
	check(t, db.Close())
	if len(read(t, path+".keys")) >= len(rotated) {
		t.Fatal("expired secrets retained after an idle sweep")
	}
	db, live = profile(t, path, key, &now, false)
	if _, err := db.Identity().Card(nil, next.Revision+1, start); !errors.Is(err, p.ErrExpired) {
		t.Fatal("retirement floor did not survive restart", err)
	}
	current, err := live.Card(nil)
	check(t, err)
	decrypt(t, db, packet(t, current, now), now)
}

func TestInterruptedCardPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "vault.db")
	key, now := randomKey(), time.Unix(1800000000, 0)
	db, _ := profile(t, path, key, &now, true)
	var published p.Card
	for range 2 {
		var pending p.Card
		err := db.Update(func(tx *s.Tx) error {
			var err error
			pending, err = db.Identity().Card(nil, now.Unix()*1024, now)
			if err != nil {
				return err
			}
			if err := s.Put(tx, "local", "card", pending); err != nil {
				return err
			}
			// Simulate a failure after the file is durable but before the
			// database transaction commits, on initial issue and renewal.
			return p.ErrConflict
		})
		if !errors.Is(err, p.ErrConflict) {
			t.Fatal(err)
		}
		check(t, db.Close())
		var live *v.Vault
		db, live = profile(t, path, key, &now, false)
		check(t, db.View(func(tx *s.Tx) error {
			prev, _, err := s.Get[p.Card](tx, "local", "card")
			if err == nil && prev.Revision != published.Revision {
				t.Fatal("aborted card committed")
			}
			return err
		}))
		published, err = live.Card(nil)
		check(t, err)
		if !published.SameAddress(pending) {
			t.Fatal("lost durable keys after interrupted publication")
		}
		now = now.Add(20 * 24 * time.Hour)
	}
}

func TestReceiveKeysRejectSubstitutionAndDamage(t *testing.T) {
	key, now := randomKey(), time.Unix(1800000000, 0)
	path := filepath.Join(t.TempDir(), "private", "vault.db")
	// Shared unlock key, distinct salts and identities.
	for _, path := range []string{path, path + ".other"} {
		db, vault := profile(t, path, key, &now, true)
		_, err := vault.Card(nil)
		check(t, err)
		check(t, db.Close())
	}
	db := read(t, path)
	good := read(t, path+".keys")
	forged := bytes.Clone(good)
	forged[len(forged)-1] ^= 1
	cases := map[string][]byte{
		"missing":   nil,
		"empty":     {},
		"truncated": good[:len(good)-1],
		"oversized": make([]byte, 2048),
		"tampered":  forged,
		"swapped":   read(t, path+".other.keys"),
		"hardlink":  good,
	}
	if runtime.GOOS != "windows" {
		cases["symlink"] = nil
		cases["permissions"] = good
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			test := path + "." + name
			sidecar := test + ".keys"
			check(t, os.WriteFile(test, db, 0600))
			if data != nil {
				check(t, os.WriteFile(sidecar, data, 0600))
			}
			switch name {
			case "hardlink":
				check(t, os.Link(sidecar, sidecar+".link"))
			case "symlink":
				check(t, os.Symlink(path+".keys", sidecar))
			case "permissions":
				check(t, os.Chmod(sidecar, 0644))
			}
			if opened, err := s.Open(test, key, false); err == nil {
				opened.Close()
				t.Fatal("accepted invalid receive keys")
			}
			if name == "missing" {
				absent(t, sidecar)
			} else if data != nil && !bytes.Equal(read(t, sidecar), data) {
				t.Fatal("rewrote rejected key file")
			}
		})
	}
}

func TestReceiveKeyWritesRefuseCollisions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "vault.db")
	key, now := randomKey(), time.Unix(1800000000, 0)
	db, live := profile(t, path, key, &now, true)
	sidecar := path + ".keys"
	if runtime.GOOS != "windows" {
		dir := filepath.Dir(path)
		check(t, os.Rename(dir, dir+".original"))
		check(t, os.Mkdir(dir, 0700))
		if _, err := live.Card(nil); err == nil {
			t.Fatal("wrote keys into a replacement directory")
		}
		absent(t, sidecar)
		check(t, os.Remove(dir))
		check(t, os.Rename(dir+".original", dir))
	}
	sentinel := []byte("unrelated file")
	check(t, os.WriteFile(sidecar, sentinel, 0600))
	if _, err := live.Card(nil); err == nil || !bytes.Equal(read(t, sidecar), sentinel) {
		t.Fatal("initial publication overwrote a file created after open")
	}
	check(t, os.Remove(sidecar))
	card, err := live.Card(nil)
	check(t, err)
	if card.Revision != now.Unix()*1024 {
		t.Fatal("failed publication committed a card")
	}
	saved := read(t, sidecar)
	future := now.Add(100 * 24 * time.Hour).Unix()
	check(t, os.Rename(sidecar, sidecar+".original"))
	if err := db.Identity().RetireKeys(future); err == nil {
		t.Fatal("rotation silently replaced missing keys")
	}
	absent(t, sidecar)
	check(t, os.WriteFile(sidecar, saved, 0600))
	if err := db.Identity().RetireKeys(future); err == nil || !bytes.Equal(read(t, sidecar), saved) {
		t.Fatal("rotation overwrote a different inode")
	}
	check(t, os.Remove(sidecar))
	check(t, os.Rename(sidecar+".original", sidecar))
	changed := bytes.Clone(saved)
	changed[0] ^= 1
	check(t, os.WriteFile(sidecar, changed, 0600))
	if err := db.Identity().RetireKeys(future); err == nil || !bytes.Equal(read(t, sidecar), changed) {
		t.Fatal("rotation overwrote modified ciphertext")
	}
	check(t, os.WriteFile(sidecar, saved, 0600))
	check(t, os.Link(sidecar, sidecar+".hard"))
	if err := db.Identity().RetireKeys(future); err == nil {
		t.Fatal("rotation replaced multiply linked keys")
	}
	check(t, os.Remove(sidecar+".hard"))
	decrypt(t, db, packet(t, card, now), now)
	check(t, db.Close())
	if err := db.Identity().RetireKeys(future); !errors.Is(err, os.ErrClosed) {
		t.Fatal("stale identity could write after close", err)
	}
	files, err := os.ReadDir(filepath.Dir(path))
	check(t, err)
	if len(files) != 2 || !bytes.Equal(read(t, sidecar), saved) {
		t.Fatal("failed rotations changed state or left temporary files")
	}
}

func TestCreateAndRestoreRejectOccupiedPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "vault.db")
	key, now := randomKey(), time.Unix(1800000000, 0)
	db, live := profile(t, path, key, &now, true)
	_, err := live.Card(nil)
	check(t, err)
	backup := path + ".backup"
	check(t, db.Backup(backup))
	check(t, db.Close())
	dest := path + ".restored"
	for _, target := range []string{dest, dest + ".keys"} {
		sentinel := []byte("preexisting data")
		check(t, os.WriteFile(target, sentinel, 0600))
		if _, err := s.Restore(dest, backup, key); !errors.Is(err, os.ErrExist) {
			t.Fatal("restore accepted collision", err)
		}
		if opened, err := s.Open(dest, key, true); !errors.Is(err, os.ErrExist) {
			if opened != nil {
				opened.Close()
			}
			t.Fatal("profile creation accepted collision", err)
		}
		if !bytes.Equal(read(t, target), sentinel) {
			t.Fatal("changed preexisting data")
		}
		check(t, os.Remove(target))
		absent(t, dest)
		absent(t, dest+".keys")
	}
	if _, err := s.Restore(dest, backup, randomKey()); !errors.Is(err, p.ErrAuth) {
		t.Fatal("wrong archive key", err)
	}
	absent(t, dest)
	absent(t, dest+".keys")
}

func TestReadOnlyBackupRecoversNotesWithoutReceiveKeys(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "source", "vault.db")
	dest := filepath.Join(root, "copy", "vault.db")
	backup := filepath.Join(root, "archive", "state.vault")
	key, now := randomKey(), time.Unix(1800000000, 0)
	db, live := profile(t, path, key, &now, true)
	card, err := live.Card(nil)
	check(t, err)
	const marker = "synthetic local record"
	record, err := live.Remember(v.Note{Request: "backup-fixture", Kind: "note", Text: marker})
	check(t, err)
	check(t, db.Close())
	check(t, os.Rename(path+".keys", path+".keys.offline"))
	before := read(t, path)
	if other, err := s.Open(path, key, false); err == nil {
		other.Close()
		t.Fatal("could start a live profile without its receive keys")
	}
	if err := s.BackupProfile(path, backup, randomKey()); !errors.Is(err, p.ErrAuth) {
		t.Fatal("accepted the wrong unlock key", err)
	}
	absent(t, backup)
	if err := s.BackupProfile(path, path+".keys", key); !errors.Is(err, p.ErrInvalid) {
		t.Fatal("backup occupied the device key file", err)
	}
	check(t, s.BackupProfile(path, backup, key))
	absent(t, path+".keys")
	if !bytes.Equal(before, read(t, path)) || bytes.Contains(read(t, backup), []byte(marker)) {
		t.Fatal("backup changed live state or exposed the note")
	}
	id, err := s.Restore(dest, backup, key)
	check(t, err)
	_, restored := profile(t, dest, key, &now, false)
	note, err := restored.Inspect(record)
	check(t, err)
	if id != card.ID || note.Record.Text != marker {
		t.Fatal("lost identity or note")
	}
}
