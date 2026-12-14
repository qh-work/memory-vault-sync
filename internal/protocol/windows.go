package protocol

import (
	"bytes"
	"cmp"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"slices"
	"sync"
)

// Private receive keys are independent of the long-term signing keys and
// each other. Publish a bounded schedule so senders can use the current key
// without a round trip to a sleeping recipient or to a trusted directory.
const (
	keyPeriod    = 7 * 24 * 3600
	boxSize      = mlkem.EncapsulationKeySize768 + 32
	sealOverhead = mlkem.CiphertextSize768 + 32 + 16
	maxWindows   = 7 // previous, current and up to five future windows
)

var kem = hpke.MLKEM768X25519()

func (c Card) windows() (int64, int64) {
	// A sender's clock can be slightly behind the card issuer's clock.
	first := max(0, c.Expires-MaxCardTTL-MaxClockSkew) / keyPeriod
	return first, (c.Expires - 1) / keyPeriod
}

func (c Card) validBoxes() bool {
	first, last := c.windows()
	if int64(len(c.Box)) != (last-first+1)*boxSize {
		return false
	}
	for start := 0; start < len(c.Box); start += boxSize {
		raw := c.Box[start : start+boxSize]
		if _, err := kem.NewPublicKey(raw); err != nil {
			return false
		}
		for prev := 0; prev < start; prev += boxSize {
			if bytes.Equal(raw, c.Box[prev:prev+boxSize]) {
				return false
			}
		}
	}
	return true
}

func (c Card) boxAt(when int64) (hpke.PublicKey, error) {
	first, last := c.windows()
	index := when / keyPeriod
	if when < 1 || index < first || index > last || int64(len(c.Box)) != (last-first+1)*boxSize {
		return nil, ErrInvalid
	}
	offset := (index - first) * boxSize
	return kem.NewPublicKey(c.Box[offset : offset+boxSize])
}

type windowKey struct {
	index int64
	seed  [32]byte
}

type keyRing struct {
	mu      sync.Mutex
	floor   int64 // never recreate a retired window on clock rollback
	slots   []windowKey
	persist func([]byte) error
}

// ConfigureKeys attaches the encrypted state file at profile open. In-memory
// identities used by tests and simulations have no persistence callback.
// The on-disk plaintext is fixed width: floor (u64), then ordered pairs of
// (u64 index, 32-byte X-Wing seed), with integers in network order.
func (i *Identity) ConfigureKeys(raw []byte, persist func([]byte) error) error {
	r := &i.keys
	r.mu.Lock()
	defer r.mu.Unlock()
	if persist == nil || r.persist != nil || r.slots != nil || r.floor != 0 {
		return ErrInvalid
	}
	if len(raw) == 0 {
		r.persist = persist
		return nil
	}
	if len(raw) < 8 || (len(raw)-8)%40 != 0 || len(raw) > 8+40*maxWindows {
		return ErrCorrupt
	}
	floor := int64(binary.BigEndian.Uint64(raw[:8]))
	if floor < 0 || floor > MaxRevision/keyPeriod {
		return ErrCorrupt
	}
	keys := make([]windowKey, (len(raw)-8)/40)
	for n := range keys {
		start := 8 + 40*n
		index := int64(binary.BigEndian.Uint64(raw[start:]))
		if index < floor || index > MaxRevision/keyPeriod || n > 0 && index <= keys[n-1].index {
			clear(keys)
			return ErrCorrupt
		}
		keys[n].index = index
		copy(keys[n].seed[:], raw[start+8:start+40])
		if keys[n].seed == [32]byte{} {
			clear(keys)
			return ErrCorrupt
		}
		for j := range n {
			if keys[j].seed == keys[n].seed {
				clear(keys)
				return ErrCorrupt
			}
		}
	}
	r.floor, r.slots, r.persist = floor, keys, persist
	return nil
}

func (r *keyRing) private(index int64) (hpke.PrivateKey, error) {
	for n := range r.slots {
		if r.slots[n].index == index {
			return kem.NewPrivateKey(r.slots[n].seed[:])
		}
	}
	return nil, ErrAuth
}

// commit runs under mu. A failed save must never publish a public key for
// which a restarted recipient has no private key.
func (r *keyRing) commit(floor int64, next []windowKey) error {
	if r.persist != nil {
		raw := make([]byte, 0, 8+40*len(next))
		raw = binary.BigEndian.AppendUint64(raw, uint64(floor))
		for n := range next {
			raw = binary.BigEndian.AppendUint64(raw, uint64(next[n].index))
			raw = append(raw, next[n].seed[:]...)
		}
		err := r.persist(raw)
		clear(raw)
		if err != nil {
			clear(next)
			return err
		}
	}
	clear(r.slots)
	r.slots, r.floor = next, floor
	return nil
}

// RetireKeys drops each private key once no packet made in that time
// window can still have a valid TTL. Idle profiles catch up on reopening.
func (i *Identity) RetireKeys(now int64) error {
	if now < 1 || now > MaxRevision {
		return ErrInvalid
	}
	r := &i.keys
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.retire(now)
}

func (r *keyRing) retire(now int64) error {
	floor := max(0, now-MaxTTL) / keyPeriod
	// A clock correction must not lock the host out of its local notes.
	// issueKeys never recreates windows below the saved floor.
	if floor < r.floor {
		return nil
	}
	if len(r.slots) == 0 || r.slots[0].index >= floor {
		return nil
	}
	at := 0
	for at < len(r.slots) && r.slots[at].index < floor {
		at++
	}
	return r.commit(floor, append([]windowKey(nil), r.slots[at:]...))
}

func (i *Identity) issueKeys(now int64) ([]byte, error) {
	r := &i.keys
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.retire(now); err != nil {
		return nil, err
	}
	first, last := (Card{Address: Address{Expires: now + MaxCardTTL}}).windows()
	if first < r.floor {
		return nil, ErrExpired
	}
	next := make([]windowKey, len(r.slots), maxWindows)
	copy(next, r.slots)
	for idx := first; idx <= last; idx++ {
		if slices.ContainsFunc(next, func(w windowKey) bool { return w.index == idx }) {
			continue
		}
		if len(next) == maxWindows {
			clear(next)
			return nil, ErrCapacity
		}
		next = append(next, windowKey{index: idx})
		rand.Read(next[len(next)-1].seed[:])
	}
	if len(next) == len(r.slots) {
		clear(next)
	} else {
		slices.SortFunc(next, func(a, b windowKey) int { return cmp.Compare(a.index, b.index) })
		if err := r.commit(r.floor, next); err != nil {
			return nil, err
		}
	}
	boxes := make([]byte, 0, (last-first+1)*boxSize)
	for idx := first; idx <= last; idx++ {
		key, err := r.private(idx)
		if err != nil {
			return nil, err
		}
		boxes = append(boxes, key.PublicKey().Bytes()...)
	}
	return boxes, nil
}

// CheckLocalCard rejects an authentic but stale sidecar missing a key
// promised by the most recently advertised card.
func (i *Identity) CheckLocalCard(card Card) error {
	if card.ID != i.ID || card.Verify(card.Expires-MaxCardTTL) != nil {
		return ErrCorrupt
	}
	r := &i.keys
	r.mu.Lock()
	defer r.mu.Unlock()
	first, last := card.windows()
	for idx := max(first, r.floor); idx <= last; idx++ {
		key, err := r.private(idx)
		start := (idx - first) * boxSize
		if err != nil || !bytes.Equal(key.PublicKey().Bytes(), card.Box[start:start+boxSize]) {
			return ErrCorrupt
		}
	}
	return nil
}

func (i *Identity) receiveKey(created, now int64) (hpke.PrivateKey, error) {
	r := &i.keys
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.retire(now); err != nil {
		return nil, err
	}
	return r.private(created / keyPeriod)
}

// VerifyOwnCard also checks the current receive key before reusing a cached
// advertisement. A clock rollback must not revive a retired public key.
func (i *Identity) VerifyOwnCard(c Card, now int64) error {
	if c.ID != i.ID {
		return ErrAuth
	}
	if err := c.Verify(now); err != nil {
		return err
	}
	pub, err := c.boxAt(now)
	if err != nil {
		return ErrInvalid
	}
	r := &i.keys
	r.mu.Lock()
	defer r.mu.Unlock()
	if now/keyPeriod < r.floor {
		return ErrExpired
	}
	key, err := r.private(now / keyPeriod)
	if err != nil || !bytes.Equal(pub.Bytes(), key.PublicKey().Bytes()) {
		return ErrAuth
	}
	return nil
}
