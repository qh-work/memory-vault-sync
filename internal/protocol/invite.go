package protocol

import (
	"crypto/subtle"
	"encoding/base64"
	"strings"
	"time"
)

// The entire line is a short-lived bearer capability. It belongs on the
// operators' private channel, never in prompts, argv, logs, notes or mail.
const (
	InviteTTL    = 5 * time.Minute
	MaxInvite    = 36 * 1024
	invitePrefix = "mv2."
)

type Offer struct {
	Card   Card   `json:"card"`
	Nonce  string `json:"nonce"`
	Until  int64  `json:"until"`
	Expect string `json:"expect,omitempty"`
	Via    string `json:"via,omitempty"`
}

type Invitation struct {
	Offer
	Signature []byte `json:"signature"`
}

func (i *Identity) Invite(card Card, expect, via string, now time.Time) (string, error) {
	if err := i.VerifyOwnCard(card, now.Unix()); err != nil {
		return "", err
	}
	o := Offer{card, RandomID(), now.Add(InviteTTL).Unix(), expect, via}
	sig, err := i.sign("invite", o)
	if err != nil {
		return "", err
	}
	inv := Invitation{o, sig}
	if err := inv.verify(now.Unix()); err != nil {
		return "", err
	}
	raw, err := Encode(inv)
	if err != nil {
		return "", err
	}
	token := invitePrefix + base64.RawURLEncoding.EncodeToString(raw)
	if len(token) > MaxInvite {
		return "", ErrCapacity
	}
	return token, nil
}

func (inv Invitation) verify(now int64) error {
	if inv.Until <= now || inv.Until > now+int64(InviteTTL/time.Second)+MaxClockSkew || inv.Card.Expires < inv.Until {
		return ErrExpired
	}
	if !ValidID(inv.Nonce) || inv.Card.Router ||
		inv.Expect != "" && (!ValidID(inv.Expect) || inv.Expect == inv.Card.ID) ||
		inv.Via == "" && len(inv.Card.Endpoints) != 1 ||
		inv.Via != "" && (!ValidID(inv.Via) || inv.Via == inv.Card.ID || inv.Via == inv.Expect || len(inv.Card.Endpoints) != 0) {
		return ErrInvalid
	}
	if err := inv.Card.Verify(now); err != nil {
		return err
	}
	if !verify(inv.Card.ID, "invite", inv.Offer, inv.Signature) {
		return ErrAuth
	}
	return nil
}

// ReadInvite enforces both sides' optional identity pins and the local choice
// of relay. A token cannot select a relay or switch a host into relay mode.
func (i *Identity) ReadInvite(token, expect, via string, now int64) (Invitation, error) {
	var inv Invitation
	tail, ok := strings.CutPrefix(token, invitePrefix)
	if !ok || len(token) > MaxInvite || strings.ContainsAny(tail, "\r\n") {
		return Invitation{}, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(tail)
	if err != nil || DecodeCanonical(raw, &inv) != nil {
		return Invitation{}, ErrInvalid
	}
	if err := inv.verify(now); err != nil {
		return Invitation{}, err
	}
	if inv.Card.ID == i.ID || inv.Via == i.ID || inv.Via != via || expect != "" && inv.Card.ID != expect ||
		inv.Expect != "" && inv.Expect != i.ID {
		return Invitation{}, ErrAuth
	}
	return inv, nil
}

// Only the temporary invitation handler compares this value. Normal mail
// listeners never grant authority, even for a well-formed response.
func Proves(proof, token string) bool {
	return subtle.ConstantTimeCompare([]byte(proof), []byte(Digest([]byte(token)))) == 1
}

// Relay pairing uses the existing quota-controlled envelope. Its separate HPKE
// context prevents a response from being interpreted as mail or vice versa.
type pairReply struct {
	Proof string `json:"proof"`
	Card  Card   `json:"card"`
}

func (i *Identity) SealPair(inv Invitation, token string, card Card, now time.Time) (Packet, error) {
	if err := inv.verify(now.Unix()); err != nil {
		return Packet{}, err
	}
	if inv.Via == "" || inv.Card.ID == i.ID || inv.Via == i.ID || inv.Expect != "" && inv.Expect != i.ID ||
		card.ID != i.ID || card.Router || len(card.Endpoints) != 0 {
		return Packet{}, ErrAuth
	}
	if err := i.VerifyOwnCard(card, now.Unix()); err != nil {
		return Packet{}, err
	}
	return i.sealValue(inv.Card, pairReply{Digest([]byte(token)), card}, int64(InviteTTL/time.Second), now, "hpke-pair")
}

func (i *Identity) OpenPair(packet Packet, token string, now int64) (Card, error) {
	var reply pairReply
	if err := i.openValue(packet, now, "hpke-pair", &reply); err != nil {
		return Card{}, err
	}
	if packet.From != reply.Card.ID || reply.Card.Router || len(reply.Card.Endpoints) != 0 || !Proves(reply.Proof, token) {
		return Card{}, ErrAuth
	}
	if err := reply.Card.Verify(now); err != nil {
		return Card{}, err
	}
	return reply.Card, nil
}
