package store

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"sync"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	keySuffix   = ".keys"
	maxKeyBytes = 1024
)

// Rotating secrets never enter bbolt, including its free pages and snapshots.
// The database lock serializes processes. Keep the last authenticated file
// identity and ciphertext so rotation refuses an unexpected replacement.
type keyFile struct {
	mu   sync.Mutex
	path string
	dir  os.FileInfo
	seal cipher.AEAD
	aad  []byte
	info os.FileInfo
	last []byte
}

func newKeyFile(path string, dir os.FileInfo, key []byte, id string) (*keyFile, error) {
	seal, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &keyFile{path: path, dir: dir, seal: seal, aad: []byte(profile + "/box-keys\x00" + id)}, nil
}

func (k *keyFile) configure(id *p.Identity, card p.Card) error {
	if len(card.Box) == 0 && (card.ID != "" || card.Expires != 0 || card.Router || len(card.Endpoints) != 0 || len(card.Signature) != 0) {
		return p.ErrCorrupt
	}
	data, st, err := k.read()
	var raw []byte
	switch {
	case errors.Is(err, os.ErrNotExist):
		if len(card.Box) != 0 {
			return p.ErrCorrupt
		}
	case err != nil:
		return err
	default:
		n := k.seal.NonceSize()
		raw, err = k.seal.Open(nil, data[:n], data[n:], k.aad)
		if err != nil {
			return p.ErrCorrupt
		}
		defer clear(raw)
		k.info, k.last = st, data
	}
	if err := id.ConfigureKeys(raw, k.persist); err != nil {
		return err
	}
	if len(card.Box) != 0 {
		return id.CheckLocalCard(card)
	}
	return nil
}

func (k *keyFile) read() ([]byte, os.FileInfo, error) {
	f, st, err := openPrivate(k.path, os.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	overhead := int64(k.seal.NonceSize() + k.seal.Overhead())
	if st.Size() <= overhead || st.Size() > overhead+maxKeyBytes {
		return nil, nil, p.ErrCorrupt
	}
	data, err := io.ReadAll(io.LimitReader(f, st.Size()+1))
	if err != nil || int64(len(data)) != st.Size() {
		return nil, nil, p.ErrCorrupt
	}
	current, err := SecureFile(k.path)
	if err != nil || !os.SameFile(st, current) {
		return nil, nil, p.ErrAuth
	}
	return data, st, nil
}

func (k *keyFile) match(expected os.FileInfo, ciphertext []byte) error {
	data, info, err := k.read()
	if err != nil {
		return err
	}
	if !os.SameFile(expected, info) || !bytes.Equal(ciphertext, data) {
		return p.ErrAuth
	}
	return nil
}

// persist may run inside an application write transaction. It must durably
// install the encrypted keys before the corresponding card can be committed,
// without opening a second transaction or retaining the caller's plaintext.
func (k *keyFile) persist(raw []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.seal == nil {
		return os.ErrClosed
	}
	if len(raw) == 0 || len(raw) > maxKeyBytes {
		return p.ErrCorrupt
	}
	dir, err := privateDirectory(k.path, false)
	if err != nil || !os.SameFile(dir, k.dir) {
		return p.ErrAuth
	}
	nonce := make([]byte, k.seal.NonceSize())
	rand.Read(nonce)
	data := k.seal.Seal(nonce, nonce, raw, k.aad)
	tmp, err := stage(k.path, ".rotate-*.tmp", func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
	if err != nil {
		return err
	}
	defer tmp.remove()
	if k.info == nil {
		// No-replace publication, even if a file appeared after Open.
		if err := tmp.installNew(k.path); err != nil {
			return err
		}
	} else {
		if err := tmp.check(); err != nil {
			return err
		}
		if err := k.match(k.info, k.last); err != nil {
			return err
		}
		if err := os.Rename(tmp.name, k.path); err != nil {
			return err
		}
		tmp.name = ""
	}
	if err := syncDir(k.path); err != nil {
		return err
	}
	if err := k.match(tmp.info, data); err != nil {
		return err
	}
	k.info, k.last = tmp.info, data
	return nil
}

// An Identity retained by a caller cannot write keys after DB.Close releases
// the process lock.
func (k *keyFile) close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.seal = nil
}
