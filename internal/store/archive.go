package store

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"io"
	"os"
	"path/filepath"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// The HMAC covers the header and every byte of one consistent encrypted
// transaction snapshot. It catches truncation, reordering and dropped rows.
// It cannot distinguish two authentic backups of different ages.
const magic = "MemoryVault-Backup\x00\x02"
const headerSize = len(magic) + 32

func archiveMAC(key, salt []byte) (hash.Hash, error) {
	if len(key) != 32 || len(salt) != 32 {
		return nil, p.ErrAuth
	}
	macKey, err := hkdf.Key(sha256.New, key, salt, profile+"/archive", 32)
	if err != nil {
		return nil, err
	}
	defer clear(macKey)
	return hmac.New(sha256.New, macKey), nil
}

// BackupProfile is deliberately read-only. With the original unlock key a
// host can salvage local notes even after losing the live receive keys.
// Never return the DB or permit network operations on this unchecked state.
func BackupProfile(path, destination string, key []byte) error {
	db, err := open(path, key, openOptions{archiveOnly: true})
	if err != nil {
		return err
	}
	defer db.Close()
	return db.Backup(destination)
}

// Backup contains the encrypted bbolt snapshot, never the live receive keys.
func (d *DB) Backup(path string) error {
	dest, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if dest == d.keys.path {
		return p.ErrInvalid
	}
	return publishArchive(dest, d.writeArchive)
}

func (d *DB) writeArchive(w io.Writer) error {
	mac := hmac.New(sha256.New, d.archiveKey)
	body := io.MultiWriter(w, mac)
	if _, err := body.Write(append([]byte(magic), d.salt...)); err != nil {
		return err
	}
	if err := d.snapshot(body); err != nil {
		return err
	}
	n, err := w.Write(mac.Sum(nil))
	if err == nil && n != sha256.Size {
		return io.ErrShortWrite
	}
	return err
}

// Stage beside the destination, which may be on a different volume from
// the vault. The final name appears only after the full archive and its tag
// have been written, synced and closed. A racing creator wins without loss.
func publishArchive(path string, write func(io.Writer) error) error {
	dir, err := privateDirectory(path, true)
	if err != nil {
		return err
	}
	if err := requireAbsent(path); err != nil {
		return err
	}
	tmp, err := stage(path, ".backup-*.tmp", write)
	if err != nil {
		return err
	}
	defer tmp.remove()
	current, err := privateDirectory(path, false)
	if err != nil || !os.SameFile(dir, current) {
		return p.ErrAuth
	}
	if err := tmp.installNew(path); err != nil {
		return err
	}
	return syncDir(path)
}

// Restore authenticates the entire stream before bbolt parses any pages.
// A fresh private temporary file is published with a no-replace link.
// Existing identity or state files are never overwritten by a restore.
func Restore(path, source string, key []byte) (string, error) {
	f, st, err := openPrivate(source, os.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer f.Close()
	length := st.Size() - int64(headerSize) - sha256.Size
	if length <= 0 {
		return "", p.ErrCorrupt
	}
	header := make([]byte, headerSize)
	if _, err := io.ReadFull(f, header); err != nil || string(header[:len(magic)]) != magic {
		return "", p.ErrCorrupt
	}
	mac, err := archiveMAC(key, header[len(magic):])
	if err != nil {
		return "", err
	}
	mac.Write(header)
	if _, err := privateDirectory(path, true); err != nil {
		return "", err
	}
	if err := requireAbsent(path + keySuffix); err != nil {
		return "", err
	}
	tmp, err := stage(path, ".restore-*.db", func(w io.Writer) error {
		if _, err := io.CopyN(io.MultiWriter(mac, w), f, length); err != nil {
			return p.ErrCorrupt
		}
		var tag [sha256.Size]byte
		if _, err := io.ReadFull(f, tag[:]); err != nil || !hmac.Equal(tag[:], mac.Sum(nil)) {
			return p.ErrAuth
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	defer tmp.remove()
	db, err := open(tmp.name, key, openOptions{restoring: tmp.info})
	if err != nil {
		return "", err
	}
	id := db.Identity().ID
	if err := db.Close(); err != nil {
		return "", err
	}
	// Recheck after copying and validating the potentially large archive.
	if err := requireAbsent(path + keySuffix); err != nil {
		return "", err
	}
	if err := tmp.installNew(path); err != nil {
		return "", err
	}
	return id, syncDir(path)
}
