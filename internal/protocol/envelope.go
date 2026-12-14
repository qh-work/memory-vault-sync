package protocol

import (
	"crypto/hpke"
	"encoding/binary"
	"time"
)

// Claim contains just the information that can be disclosed to a peer.
// Local graph edges, search terms, delivery addresses and request IDs stay local.
type Claim struct {
	Author  string   `json:"author"`
	Nonce   string   `json:"nonce"`
	Created int64    `json:"created"`
	Kind    string   `json:"kind"`
	Text    string   `json:"text"`
	Tags    []string `json:"tags,omitempty"`
}

type Record struct {
	Claim
	ID        string `json:"id"`
	Signature []byte `json:"signature"`
}

func CheckClaim(kind, text string, tags []string) error {
	switch kind {
	case "note", "fact", "decision", "preference", "goal", "progress", "correction", "experience":
	default:
		return ErrInvalid
	}
	if err := Text(text, MaxRecordBytes); err != nil {
		return err
	}
	if len(tags) > 12 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, tag := range tags {
		if err := Text(tag, 64); err != nil {
			return err
		}
		if seen[tag] {
			return ErrInvalid
		}
		seen[tag] = true
	}
	return nil
}

func (i *Identity) Record(kind, text string, tags []string, now time.Time) (Record, error) {
	if err := CheckClaim(kind, text, tags); err != nil {
		return Record{}, err
	}
	c := Claim{i.ID, RandomID(), now.Unix(), kind, text, tags}
	sig, err := i.sign("memory", c)
	if err != nil {
		return Record{}, err
	}
	return Record{c, valueID("memory", c), sig}, nil
}

func (r Record) Verify(author string, now int64) error {
	if r.Author != author || !ValidID(r.Nonce) || r.Created < 1 || r.Created > now+MaxClockSkew ||
		r.ID != valueID("memory", r.Claim) || !verify(author, "memory", r.Claim, r.Signature) {
		return ErrAuth
	}
	return CheckClaim(r.Kind, r.Text, r.Tags)
}

// Content is encrypted for the destination. No message grants execution rights.
type Content struct {
	Text    string        `json:"text,omitempty"`
	Records []Record      `json:"records,omitempty"`
	ReplyTo string        `json:"reply_to,omitempty"`
	Work    *Work         `json:"work,omitempty"`
	Answer  *SignedAnswer `json:"answer,omitempty"`
}

func (c Content) Validate(author string, now int64) error {
	if c.Answer != nil {
		if err := c.CheckWork(); err != nil {
			return err
		}
		return c.Answer.authenticate(author, now)
	}
	if c.Work != nil {
		return c.CheckWork()
	}
	if c.Text == "" && len(c.Records) == 0 || len(c.Records) > MaxAttachments || c.ReplyTo != "" && !ValidID(c.ReplyTo) {
		return ErrInvalid
	}
	if c.Text != "" {
		if err := Text(c.Text, MaxMessageBytes); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, r := range c.Records {
		if seen[r.ID] {
			return ErrInvalid
		}
		if err := r.Verify(author, now); err != nil {
			return err
		}
		seen[r.ID] = true
	}
	return nil
}

const MinCiphertext = 1024 + sealOverhead

type Header struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
}

func (c Content) validatePacket(h Header, now int64) error {
	if a := c.Answer; a != nil && (a.To != h.To || a.AsOf > h.Created || a.Expires != h.Expires) {
		return ErrAuth
	}
	return c.Validate(h.From, now)
}

type commitment struct {
	Header
	Digest string `json:"digest"`
}
type Packet struct {
	Header
	Cipher    []byte `json:"cipher"`
	Signature []byte `json:"signature"`
}

func (p Packet) ID() string          { return valueID("packet", p.binding()) }
func (p Packet) binding() commitment { return commitment{p.Header, Digest(p.Cipher)} }

func (p Packet) Verify(now int64) error {
	if !ValidID(p.To) || p.From == p.To || len(p.Cipher) < MinCiphertext || (len(p.Cipher)-sealOverhead)%1024 != 0 || len(p.Cipher) > MaxCiphertext ||
		p.Created <= 0 || p.Created > MaxRevision-MaxTTL || p.Created > now+MaxClockSkew || p.Expires < p.Created+60 || p.Expires > p.Created+MaxTTL {
		return ErrInvalid
	}
	if p.Expires <= now {
		return ErrExpired
	}
	if !verify(p.From, "packet", p.binding(), p.Signature) {
		return ErrAuth
	}
	return nil
}

// X-Wing HPKE base mode, with both signatures over header and ciphertext digest.
// The encrypted inner length hides exact message sizes within 1 KiB buckets.
func (i *Identity) Seal(to Card, c Content, ttl int64, now time.Time) (Packet, error) {
	if ttl < 60 || ttl > MaxTTL || to.ID == i.ID {
		return Packet{}, ErrInvalid
	}
	if err := to.Verify(now.Unix()); err != nil {
		return Packet{}, err
	}
	if err := c.validatePacket(Header{i.ID, to.ID, now.Unix(), now.Unix() + ttl}, now.Unix()); err != nil {
		return Packet{}, err
	}
	return i.sealValue(to, c, ttl, now, "hpke")
}

func (i *Identity) sealValue(to Card, value any, ttl int64, now time.Time, role string) (Packet, error) {
	raw, err := Encode(value)
	if err != nil {
		return Packet{}, err
	}
	defer clear(raw)
	padded := make([]byte, ((len(raw)+4+1023)/1024)*1024)
	defer clear(padded)
	if len(padded)+sealOverhead > MaxCiphertext {
		return Packet{}, ErrCapacity
	}
	binary.BigEndian.PutUint32(padded, uint32(len(raw)))
	copy(padded[4:], raw)
	h := Header{i.ID, to.ID, now.Unix(), now.Unix() + ttl}
	info, err := signedBytes(role, h)
	if err != nil {
		return Packet{}, err
	}
	key, err := to.boxAt(h.Created)
	if err != nil {
		return Packet{}, ErrInvalid
	}
	sealed, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, padded)
	if err != nil {
		return Packet{}, ErrAuth
	}
	p := Packet{Header: h, Cipher: sealed}
	p.Signature, err = i.sign("packet", p.binding())
	return p, err
}

func (i *Identity) Open(p Packet, now int64) (Content, error) {
	var c Content
	if err := i.openValue(p, now, "hpke", &c); err != nil {
		return Content{}, err
	}
	if err := c.validatePacket(p.Header, now); err != nil {
		return Content{}, err
	}
	return c, nil
}

func (i *Identity) openValue(p Packet, now int64, role string, value any) error {
	if p.To != i.ID {
		return ErrAuth
	}
	if err := p.Verify(now); err != nil {
		return err
	}
	info, err := signedBytes(role, p.Header)
	if err != nil {
		return err
	}
	key, err := i.receiveKey(p.Created, now)
	if err != nil {
		return err
	}
	padded, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, p.Cipher)
	if err != nil || len(padded) < 4 || len(padded)%1024 != 0 {
		return ErrAuth
	}
	defer clear(padded)
	n := int(binary.BigEndian.Uint32(padded))
	if n < 1 || n > len(padded)-4 || len(padded)-4-n >= 1024 {
		return ErrInvalid
	}
	for _, v := range padded[4+n:] {
		if v != 0 {
			return ErrInvalid
		}
	}
	return DecodeCanonical(padded[4:4+n], value)
}

type Saved struct {
	ID   string `json:"id"`
	From string `json:"from"`
	To   string `json:"to"`
	At   int64  `json:"at"`
}
type Receipt struct {
	Saved
	Signature []byte `json:"signature"`
}

func (i *Identity) Receipt(p Packet, at int64) (Receipt, error) {
	if p.To != i.ID {
		return Receipt{}, ErrAuth
	}
	r := Receipt{Saved: Saved{p.ID(), p.From, p.To, at}}
	sig, err := i.sign("saved", r.Saved)
	r.Signature = sig
	return r, err
}
func (r Receipt) Verify(id string, h Header, now int64) error {
	if r.ID != id || r.From != h.From || r.To != h.To || r.At < h.Created-MaxClockSkew || r.At >= h.Expires || r.At > now+MaxClockSkew ||
		!verify(h.To, "saved", r.Saved, r.Signature) {
		return ErrAuth
	}
	return nil
}
