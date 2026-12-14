package protocol

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
)

// Each value can be verified offline from its pinned ID. A fixed suite and
// exact lengths leave no negotiation or classical-only interpretation.
const (
	publicSize    = ed25519.PublicKeySize + 1952 // Ed25519 || ML-DSA-65
	SignatureSize = publicSize + ed25519.SignatureSize + 3309
)

type Identity struct {
	ID      string
	signing ed25519.PrivateKey
	pq      *mldsa.PrivateKey
	public  []byte
	keys    keyRing
}

func identityID(public []byte) string {
	return Digest(append([]byte(ALPN+"\x00identity\x00"), public...))
}

// Only long-term signing keys are derived here. A captured signing seed
// cannot reproduce a single one of the independently random receive keys.
func NewIdentity(seed []byte) (*Identity, error) {
	if len(seed) != 32 {
		return nil, ErrInvalid
	}
	edSeed, err := hkdf.Key(sha256.New, seed, nil, ALPN+"/ed25519", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	signing := ed25519.NewKeyFromSeed(edSeed)
	clear(edSeed)
	pqSeed, err := hkdf.Key(sha256.New, seed, nil, ALPN+"/ml-dsa-65", mldsa.PrivateKeySize)
	if err != nil {
		return nil, err
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), pqSeed)
	clear(pqSeed)
	if err != nil {
		return nil, err
	}
	public := append(signing.Public().(ed25519.PublicKey), pq.PublicKey().Bytes()...)
	return &Identity{ID: identityID(public), signing: signing, pq: pq, public: public}, nil
}

func (i *Identity) sign(role string, value any) ([]byte, error) {
	b, err := signedBytes(role, value)
	if err != nil {
		return nil, err
	}
	sig, err := i.pq.Sign(rand.Reader, b, &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, SignatureSize)
	out = append(out, i.public...)
	out = append(out, ed25519.Sign(i.signing, b)...)
	return append(out, sig...), nil
}

func verify(id, role string, value any, sig []byte) bool {
	if len(sig) != SignatureSize || identityID(sig[:publicSize]) != id {
		return false
	}
	b, err := signedBytes(role, value)
	if err != nil || !ed25519.Verify(sig[:ed25519.PublicKeySize], b, sig[publicSize:publicSize+ed25519.SignatureSize]) {
		return false
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), sig[ed25519.PublicKeySize:publicSize])
	return err == nil && mldsa.Verify(key, b, sig[publicSize+ed25519.SignatureSize:], nil) == nil
}

// A fresh signature on identical content must not create a second delivery,
// evade replay protection, or give the same record two IDs.
func valueID(role string, value any) string {
	raw, err := signedBytes(role, value)
	if err != nil {
		return ""
	}
	return Digest(raw)
}
