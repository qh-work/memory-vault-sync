// Package protocol defines the signed values exchanged by Vault peers.
// Encoding is canonical JSON. Each signature has its own domain.
package protocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/netip"
	"strings"
	"time"
)

const (
	Version         = "1.0.0-alpha.2"
	ALPN            = "memory-vault/1"
	MaxFrame        = 1024 * 1024
	MaxTTL          = 7 * 24 * 3600
	MaxCardTTL      = 30 * 24 * 3600
	MaxClockSkew    = 120
	MaxPage         = 6
	MaxAttachments  = 4
	MaxRecordBytes  = 8192
	MaxMessageBytes = 16384
	MaxCiphertext   = 96 * 1024
	MaxRevision     = 1<<53 - 1
)

var (
	ErrInvalid  = errors.New("invalid")
	ErrExpired  = errors.New("expired")
	ErrAuth     = errors.New("unauthorized")
	ErrConflict = errors.New("conflict")
	ErrCapacity = errors.New("capacity")
	ErrMissing  = errors.New("not_found")
	ErrCorrupt  = errors.New("corrupt")
	ErrBusy     = errors.New("busy")
	ErrOffline  = errors.New("unavailable")
	ErrPrivate  = errors.New("private_input")
)

// Code is deliberately closed. Never put exception text, input or paths on the wire.
func Code(err error) string {
	if err == nil {
		return ""
	}
	for _, e := range []error{ErrInvalid, ErrExpired, ErrAuth, ErrConflict, ErrCapacity, ErrMissing, ErrCorrupt, ErrBusy, ErrOffline, ErrPrivate} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "internal"
}

func Encode(v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, ErrInvalid
	}
	raw := jsontext.Value(data)
	if err := raw.Canonicalize(jsontext.CanonicalizeRawInts(false)); err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}

// Decode rejects duplicate keys, trailing values, malformed UTF-8, aliases and unknown fields.
func Decode(data []byte, v any) error {
	if len(data) == 0 || len(data) > MaxFrame || json.Unmarshal(data, v, json.RejectUnknownMembers(true)) != nil {
		return ErrInvalid
	}
	return nil
}

// A wire object has exactly one representation, including omitted optionals.
func DecodeCanonical(data []byte, v any) error {
	if err := Decode(data, v); err != nil {
		return err
	}
	b, err := Encode(v)
	if err != nil || !bytes.Equal(data, b) {
		return ErrInvalid
	}
	return nil
}

func Digest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func ValidID(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func RandomID() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}
func signedBytes(role string, value any) ([]byte, error) {
	b, err := Encode(value)
	if err != nil {
		return nil, err
	}
	return append([]byte(ALPN+"\x00"+role+"\x00"), b...), nil
}
func verify(id, role string, value any, sig []byte) bool {
	if !ValidID(id) || len(sig) != ed25519.SignatureSize {
		return false
	}
	pub, _ := hex.DecodeString(id)
	b, err := signedBytes(role, value)
	return err == nil && ed25519.Verify(pub, b, sig)
}

var kem = hpke.DHKEM(ecdh.X25519())

type Identity struct {
	ID      string
	signing ed25519.PrivateKey
	box     hpke.PrivateKey
}

func NewIdentity(seed []byte) (*Identity, error) {
	if len(seed) != 32 {
		return nil, ErrInvalid
	}
	s, err := hkdf.Key(sha256.New, seed, nil, ALPN+"/ed25519", 32)
	if err != nil {
		return nil, err
	}
	signing := ed25519.NewKeyFromSeed(s)
	clear(s)
	ikm, err := hkdf.Key(sha256.New, seed, nil, ALPN+"/hpke", 32)
	if err != nil {
		return nil, err
	}
	box, err := kem.DeriveKeyPair(ikm)
	clear(ikm)
	if err != nil {
		return nil, err
	}
	return &Identity{hex.EncodeToString(signing.Public().(ed25519.PublicKey)), signing, box}, nil
}

func (i *Identity) sign(role string, value any) ([]byte, error) {
	b, err := signedBytes(role, value)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(i.signing, b), nil
}

type Address struct {
	ID        string   `json:"id"`
	Box       []byte   `json:"box"`
	Endpoints []string `json:"endpoints"`
	Revision  int64    `json:"revision"`
	Expires   int64    `json:"expires"`
	Router    bool     `json:"router,omitzero"`
}
type Card struct {
	Address
	Signature []byte `json:"signature"`
}

func ValidEndpoint(s string) bool {
	a, err := netip.ParseAddrPort(s)
	return err == nil && a.Port() != 0 && a.String() == s && a.Addr().Zone() == "" && !a.Addr().Is4In6() &&
		(a.Addr().IsGlobalUnicast() || a.Addr().IsLoopback())
}
func (i *Identity) Card(endpoints []string, revision int64, now time.Time) (Card, error) {
	return i.Advertise(endpoints, revision, now, false)
}
func (i *Identity) Advertise(endpoints []string, revision int64, now time.Time, router bool) (Card, error) {
	c := Card{Address: Address{i.ID, i.box.PublicKey().Bytes(), endpoints, revision, now.Unix() + MaxCardTTL, router}}
	var err error
	c.Signature, err = i.sign("contact", c.Address)
	if err != nil {
		return Card{}, err
	}
	return c, c.Verify(now.Unix())
}
func (c Card) Verify(now int64) error {
	if c.Revision < 1 || c.Revision > MaxRevision || len(c.Endpoints) > 3 || c.Router && len(c.Endpoints) != 1 || len(c.Box) != 32 {
		return ErrInvalid
	}
	if c.Expires <= now || c.Expires > now+MaxCardTTL+MaxClockSkew {
		return ErrExpired
	}
	for n, ep := range c.Endpoints {
		if !ValidEndpoint(ep) {
			return ErrInvalid
		}
		for _, prev := range c.Endpoints[:n] {
			if ep == prev {
				return ErrInvalid
			}
		}
	}
	if _, err := kem.NewPublicKey(c.Box); err != nil || !verify(c.ID, "contact", c.Address, c.Signature) {
		return ErrAuth
	}
	return nil
}
func (c Card) Replaces(old Card) error {
	if c.ID != old.ID || !bytes.Equal(c.Box, old.Box) || c.Revision < old.Revision ||
		(c.Revision == old.Revision && !bytes.Equal(c.Signature, old.Signature)) {
		return ErrConflict
	}
	return nil
}
