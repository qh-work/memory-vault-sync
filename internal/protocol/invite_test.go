package protocol

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestInviteIsBoundToIdentityRouteAndDeadline(t *testing.T) {
	a, b, c := newID(t), newID(t), newID(t)
	now := time.Unix(1800000000, 0)
	card, _ := a.Card([]string{"127.0.0.1:7045"}, 1, now)
	token, err := a.Invite(card, b.ID, "", now)
	if err != nil || len(token) > MaxInvite || !strings.HasPrefix(token, "mv2.") {
		t.Fatal(err)
	}
	inv, err := b.ReadInvite(token, a.ID, "", now.Unix())
	if err != nil || inv.Card.ID != a.ID || inv.Expect != b.ID || inv.Until != now.Add(InviteTTL).Unix() {
		t.Fatal("pin", err)
	}
	for _, test := range []struct {
		reader    *Identity
		want, via string
		at        int64
	}{
		{c, "", "", now.Unix()}, {a, "", "", now.Unix()}, {b, c.ID, "", now.Unix()},
		{b, "", c.ID, now.Unix()}, {b, "", "", inv.Until}, {b, "", "", now.Unix() - MaxClockSkew - 1},
	} {
		if _, err := test.reader.ReadInvite(token, test.want, test.via, test.at); err == nil {
			t.Fatal("accepted an invalid invitation")
		}
	}
	other, _ := a.Invite(card, b.ID, "", now)
	if other == token || !Proves(Digest([]byte(token)), token) || Proves(Digest([]byte(other)), token) {
		t.Fatal("non-unique proof")
	}
	inv.Expect = ""
	payload, _ := Encode(inv)
	for _, bad := range []string{
		"", token + "=", token + "\n", strings.ToUpper(token), " " + token, token[:8], token[:4] + strings.Repeat("x", MaxInvite),
		invitePrefix + base64.RawURLEncoding.EncodeToString(payload),
		invitePrefix + base64.RawURLEncoding.EncodeToString(append([]byte(" "), payload...)),
	} {
		if _, err := b.ReadInvite(bad, "", "", now.Unix()); err == nil {
			t.Fatal("accepted tampered or noncanonical payload")
		}
	}
	if _, err := a.Invite(card, b.ID, c.ID, now); err == nil {
		t.Fatal("advertised callback in relay mode")
	}
	if _, err := b.Invite(card, c.ID, "", now); err == nil {
		t.Fatal("issued for a different host")
	}
	if _, err := a.Invite(card, a.ID, "", now); err == nil {
		t.Fatal("self invitation")
	}
	if Text("copy "+token, MaxInvite+5) != ErrPrivate || Text(token[:48], 64) != ErrPrivate || Text("mv1."+token[4:48], 64) != ErrPrivate {
		t.Fatal("invitation accepted as text")
	}
}

func TestRelayPairEnvelopeNeverBecomesMail(t *testing.T) {
	a, b, relay := newID(t), newID(t), newID(t)
	now := time.Unix(1800000000, 0)
	dest, _ := a.Card(nil, 1, now)
	source, _ := b.Card(nil, 1, now)
	token, err := a.Invite(dest, b.ID, relay.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ReadInvite(token, "", "", now.Unix()); err == nil {
		t.Fatal("token enabled a relay")
	}
	inv, err := b.ReadInvite(token, "", relay.ID, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	packet, err := b.SealPair(inv, token, source, now)
	if err != nil || packet.Verify(now.Unix()) != nil {
		t.Fatal("bad packet", err)
	}
	if bytes.Contains(packet.Cipher, []byte(token)) || bytes.Contains(packet.Cipher, source.Box) {
		t.Fatal("plaintext reply")
	}
	got, err := a.OpenPair(packet, token, now.Unix())
	if err != nil || !bytes.Equal(got.Signature, source.Signature) {
		t.Fatal(err)
	}
	if _, err := a.Open(packet, now.Unix()); err == nil {
		t.Fatal("pair reply became mail")
	}
	if _, err := a.OpenPair(packet, token+"x", now.Unix()); err == nil {
		t.Fatal("reused response")
	}
	if _, err := a.OpenPair(packet, token, packet.Expires); err != ErrExpired {
		t.Fatal("expired reply", err)
	}
	if _, err := relay.OpenPair(packet, token, now.Unix()); err == nil {
		t.Fatal("relay could read invitation reply")
	}
	msg, _ := b.Seal(dest, Content{Text: "pair"}, 300, now)
	if _, err := a.OpenPair(msg, token, now.Unix()); err == nil {
		t.Fatal("ordinary mail paired an identity")
	}
	packet.Cipher[24] ^= 1
	if _, err := a.OpenPair(packet, token, now.Unix()); err == nil {
		t.Fatal("tampered reply")
	}
}

func TestPairRPCIsStrict(t *testing.T) {
	card := Card{}
	if (Request{Op: "pair", ID: RandomID(), Card: &card}).Validate() != nil {
		t.Fatal("valid request rejected")
	}
	for _, r := range []Request{
		{Op: "pair"}, {Op: "pair", Card: &card}, {Op: "pair", ID: RandomID()}, {Op: "pair", Card: &card, ID: "bad"},
		{Op: "pair", Card: &card, ID: RandomID(), Peer: RandomID()}, {Op: "pair", Card: &card, ID: RandomID(), Packet: &Packet{}},
		{Op: "pair", ID: RandomID(), Card: &card, After: 1},
	} {
		if r.Validate() == nil {
			t.Fatal("accepted ambiguous request")
		}
	}
}
