package store

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
	"golang.org/x/crypto/chacha20poly1305"
)

const meta = "metadata"
const profile = "peer-vault-db/2"

type DB struct {
	db         *bolt.DB
	file       *os.File // Borrowed from bbolt for live bindings. Only bbolt closes it.
	seal       cipher.AEAD
	index      []byte
	identity   *p.Identity
	keys       *keyFile
	salt       []byte
	archiveKey []byte
}
type Tx struct {
	tx *bolt.Tx
	d  *DB
}

func Open(path string, key []byte, create bool) (*DB, error) {
	d, err := open(path, key, openOptions{create: create})
	if errors.Is(err, bolterrors.ErrTimeout) {
		return nil, p.ErrBusy
	}
	return d, err
}

type openOptions struct {
	create      bool
	restoring   os.FileInfo
	archiveOnly bool
	tryLock     bool
}

// Only Restore supplies the file identity of an authenticated temporary copy.
// A live profile must always load and check its own decryption keys.
func open(path string, key []byte, options openOptions) (*DB, error) {
	create, restoring := options.create, options.restoring
	if len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
		return nil, p.ErrAuth
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, err := privateDirectory(path, create)
	if err != nil {
		return nil, err
	}
	if create {
		if err := requireAbsent(path + keySuffix); err != nil {
			return nil, err
		}
	}
	// Keep the first descriptor only. bbolt also uses OpenFile for snapshots.
	var primary *os.File
	opener := openFile(create, restoring)
	timeout := time.Second
	if options.tryLock {
		// Zero means wait forever. A short timeout returns on contention.
		timeout = time.Millisecond
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{
		ReadOnly: options.archiveOnly, Timeout: timeout, FreelistType: bolt.FreelistMapType,
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			f, err := opener(name, flags, mode)
			if err == nil && primary == nil {
				primary = f
			}
			return f, err
		},
	})
	if err != nil {
		return nil, err
	}
	d := &DB{db: db}
	var card p.Card
	setup := d.View
	if create || restoring != nil {
		setup = d.Update
	}
	err = setup(func(t *Tx) error {
		b := t.tx.Bucket([]byte(meta))
		if create {
			var err error
			b, err = t.tx.CreateBucket([]byte(meta))
			if err != nil {
				return err
			}
			salt := make([]byte, 32)
			rand.Read(salt)
			if err := b.Put([]byte("salt"), salt); err != nil {
				return err
			}
		}
		if b == nil || len(b.Get([]byte("salt"))) != 32 {
			return p.ErrCorrupt
		}
		derive := func(name string) ([]byte, error) {
			return hkdf.Key(sha256.New, key, b.Get([]byte("salt")), profile+"/"+name, 32)
		}
		d.salt = bytes.Clone(b.Get([]byte("salt")))
		if d.archiveKey, err = derive("archive"); err != nil {
			return err
		}
		k, err := derive("at-rest")
		if err != nil {
			return err
		}
		d.seal, err = chacha20poly1305.NewX(k)
		clear(k)
		if err != nil {
			return err
		}
		if d.index, err = derive("blind-index"); err != nil {
			return err
		}
		seed, err := derive("identity")
		if err != nil {
			return err
		}
		d.identity, err = p.NewIdentity(seed)
		clear(seed)
		if err != nil {
			return err
		}
		if !create {
			name, ok, err := Get[string](t, meta, "profile")
			if err != nil || !ok || name != profile {
				return p.ErrAuth
			}
			card, ok, err = Get[p.Card](t, "local", "card")
			if err != nil || ok && (card.Revision < 1 || card.Revision > p.MaxRevision) {
				return p.ErrCorrupt
			}
			if restoring != nil {
				// A restored snapshot can predate a withdrawal. Its old structured
				// outbox and agreements cannot be treated as live decisions.
				if err := Put(t, "local", "work-generation", p.RandomID()); err != nil {
					return err
				}
				if !ok {
					return nil
				}
				// The archive has no live receive keys. Force a higher
				// revision and a fresh key schedule on the next publication.
				return Put(t, "local", "card", p.Card{Address: p.Address{Revision: card.Revision}})
			}
		}
		k, err = derive("box-keys")
		if err != nil {
			return err
		}
		d.keys, err = newKeyFile(path+keySuffix, dir, k, d.identity.ID)
		clear(k)
		if err != nil {
			return err
		}
		if create {
			return Put(t, meta, "profile", profile)
		}
		return nil
	})
	if err == nil && create {
		err = syncDir(path)
	}
	if err == nil && restoring == nil && !options.archiveOnly {
		err = d.keys.configure(d.identity, card)
		d.file = primary
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func (d *DB) Identity() *p.Identity { return d.identity }
func (d *DB) Close() error {
	if d.keys != nil {
		d.keys.close()
	}
	return d.db.Close()
}
func (d *DB) snapshot(w io.Writer) error {
	return d.db.View(func(tx *bolt.Tx) error { _, err := tx.WriteTo(w); return err })
}
func (d *DB) View(fn func(*Tx) error) error {
	return d.db.View(func(tx *bolt.Tx) error { return fn(&Tx{tx, d}) })
}
func (d *DB) Update(fn func(*Tx) error) error {
	return d.db.Update(func(tx *bolt.Tx) error { return fn(&Tx{tx, d}) })
}

func (t *Tx) LocalID() string { return t.d.identity.ID }

// Blind is an unambiguous keyed lookup. Bucket names and ordering keys are
// structural metadata. No search term, contact ID or message body is a raw key.
func (t *Tx) Blind(parts ...string) string {
	m := hmac.New(sha256.New, t.d.index)
	for _, s := range parts {
		m.Write(binary.BigEndian.AppendUint64(nil, uint64(len(s))))
		m.Write([]byte(s))
	}
	return string(m.Sum(nil))
}
func Number(n uint64) string { return string(binary.BigEndian.AppendUint64(nil, n)) }
func Seq(key string) uint64  { return binary.BigEndian.Uint64([]byte(key[len(key)-8:])) }

func (t *Tx) Next(bucket string) (uint64, error) {
	b, err := t.tx.CreateBucketIfNotExists([]byte(bucket))
	if err != nil {
		return 0, err
	}
	s, err := b.NextSequence()
	if s > p.MaxRevision {
		return 0, p.ErrCapacity
	}
	return s, err
}

// Keys returns at most limit ordered keys strictly after a saved sort key.
// An empty after starts at the first key with the requested prefix.
func (t *Tx) Keys(bucket, prefix, after string, limit int) []string {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil || limit <= 0 {
		return nil
	}
	c := b.Cursor()
	start := max(prefix, after)
	key, _ := c.Seek([]byte(start))
	if string(key) == after && after != "" {
		key, _ = c.Next()
	}
	var out []string
	for ; key != nil && bytes.HasPrefix(key, []byte(prefix)) && len(out) < limit; key, _ = c.Next() {
		out = append(out, string(key))
	}
	return out
}

func (t *Tx) Delete(bucket, key string) error {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return nil
	}
	return b.Delete([]byte(key))
}

func Put[T any](t *Tx, bucket, key string, value T) error {
	b, err := t.tx.CreateBucketIfNotExists([]byte(bucket))
	if err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(raw)
	nonce := make([]byte, t.d.seal.NonceSize())
	rand.Read(nonce)
	data := t.d.seal.Seal(nonce, nonce, raw, []byte(bucket+"\x00"+key))
	return b.Put([]byte(key), data)
}

func Get[T any](t *Tx, bucket, key string) (T, bool, error) {
	var v T
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return v, false, nil
	}
	data := b.Get([]byte(key))
	if data == nil {
		return v, false, nil
	}
	size := t.d.seal.NonceSize()
	if len(data) < size+t.d.seal.Overhead() {
		return v, false, p.ErrCorrupt
	}
	raw, err := t.d.seal.Open(nil, data[:size], data[size:], []byte(bucket+"\x00"+key))
	if err != nil {
		return v, false, p.ErrCorrupt
	}
	defer clear(raw)
	if json.Unmarshal(raw, &v, json.RejectUnknownMembers(true)) != nil {
		return v, false, p.ErrCorrupt
	}
	return v, true, nil
}

func MustGet[T any](t *Tx, bucket, key string) (T, error) {
	v, ok, err := Get[T](t, bucket, key)
	if !ok && err == nil {
		err = p.ErrMissing
	}
	return v, err
}

func (t *Tx) Count(key string) (int64, error) {
	n, _, err := Get[int64](t, "counts", key)
	return n, err
}
func (t *Tx) Adjust(key string, delta, limit int64) error {
	n, err := t.Count(key)
	if err != nil {
		return err
	}
	if n < 0 || delta < -n {
		return p.ErrCorrupt
	}
	if delta > 0 && delta > limit-n {
		return p.ErrCapacity
	}
	if n+delta == 0 {
		return t.Delete("counts", key)
	}
	return Put(t, "counts", key, n+delta)
}

// Groups marks the first-byte prefixes present without reading their members.
func (t *Tx) Groups(bucket string, groups *[256]bool) {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return
	}
	c := b.Cursor()
	for k, _ := c.First(); len(k) > 0; {
		groups[k[0]] = true
		if k[0] == 255 {
			break
		}
		k, _ = c.Seek([]byte{k[0] + 1})
	}
}
