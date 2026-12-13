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
const magic = "MemoryVault-Backup\x00\x01"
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

func (d *DB) Backup(path string) error {
	return WriteNew(path, func(w io.Writer) error {
		mac := hmac.New(sha256.New, d.archiveKey)
		body := io.MultiWriter(w, mac)
		if _, err := body.Write(append([]byte(magic), d.salt...)); err != nil {
			return err
		}
		if err := d.snapshot(body); err != nil {
			return err
		}
		_, err := w.Write(mac.Sum(nil))
		return err
	})
}

// Restore authenticates the entire stream before bbolt parses any pages.
// A fresh private temporary file is published with a no-replace link.
// Existing identity or state files are never overwritten by a restore.
func Restore(path, source string, key []byte) (string, error) {
	st, err := SecureFile(source)
	if err != nil {
		return "", err
	}
	length := st.Size() - int64(headerSize) - sha256.Size
	if length <= 0 {
		return "", p.ErrCorrupt
	}
	f, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return "", p.ErrAuth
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
	if err := directory(path); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".restore-*.db")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	defer func() {
		if tmp != nil {
			tmp.Close()
		}
		if name != "" {
			os.Remove(name)
		}
	}()
	if _, err := io.CopyN(io.MultiWriter(mac, tmp), f, length); err != nil {
		return "", p.ErrCorrupt
	}
	var tag [sha256.Size]byte
	if _, err := io.ReadFull(f, tag[:]); err != nil || !hmac.Equal(tag[:], mac.Sum(nil)) {
		return "", p.ErrAuth
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	tmp = nil
	db, err := Open(name, key, false)
	if err != nil {
		return "", err
	}
	id := db.Identity().ID
	if err := db.Close(); err != nil {
		return "", err
	}
	if err := os.Link(name, path); err != nil {
		return "", err
	}
	if err := os.Remove(name); err != nil {
		return "", err
	}
	name = ""
	return id, syncDir(path)
}
