package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"slices"
	"testing"
	"time"
)

func TestPinnedHybridKeysAndSignedValueIDs(t *testing.T) {
	now := time.Unix(1800000000, 0)
	issuer, recipient := newID(t), newID(t)
	params := mldsa.MLDSA65()
	if publicSize != ed25519.PublicKeySize+params.PublicKeySize() ||
		SignatureSize != publicSize+ed25519.SignatureSize+params.SignatureSize() {
		t.Fatal("hybrid encoding drift")
	}
	card, err := recipient.Card(nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	r, err := issuer.Record("fact", "synthetic marker", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	check := func(sig []byte) bool { return verify(issuer.ID, "memory", r.Claim, sig) }
	if !check(r.Signature) || len(r.Signature) != SignatureSize {
		t.Fatal("missing required proof")
	}
	for _, n := range []int{0, ed25519.PublicKeySize, publicSize, publicSize + ed25519.SignatureSize, SignatureSize - 1} {
		changed := bytes.Clone(r.Signature)
		changed[n] ^= 1
		if check(changed) || check(r.Signature[:n]) {
			t.Fatalf("accepted corrupt or partial proof at %d", n)
		}
	}
	if check(append(bytes.Clone(r.Signature), 0)) ||
		verify(recipient.ID, "memory", r.Claim, r.Signature) ||
		verify(issuer.ID, "saved", r.Claim, r.Signature) ||
		check(r.Signature[publicSize:publicSize+ed25519.SignatureSize]) ||
		check(r.Signature[publicSize+ed25519.SignatureSize:]) {
		t.Fatal("accepted a substituted key, role, size or missing algorithm")
	}
	old := append([]byte("memory-vault/1\x00memory\x00"), mustEncode(t, r.Claim)...)
	if check(ed25519.Sign(issuer.signing, old)) {
		t.Fatal("v1 accepted")
	}
	again := r
	again.Signature, err = issuer.sign("memory", r.Claim)
	if err != nil || again.Verify(issuer.ID, now.Unix()) != nil || again.ID != r.ID ||
		bytes.Equal(again.Signature, r.Signature) {
		t.Fatal("record id or randomized signing", err)
	}
	secondCard := card
	secondCard.Signature, err = recipient.sign("contact", card.Address)
	if err != nil || secondCard.Verify(now.Unix()) != nil || secondCard.Replaces(card) != nil {
		t.Fatal("a fresh signature alone is not a card fork", err)
	}
	pkt, err := issuer.Seal(card, Content{Records: []Record{r}}, 3600, now)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := recipient.Receipt(pkt, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	pkt.Signature, err = issuer.sign("packet", pkt.binding())
	if err != nil || pkt.Verify(now.Unix()) != nil || ack.Verify(pkt.ID(), pkt.Header, now.Unix()) != nil {
		t.Fatal("valid re-signature changed delivery identity", err)
	}
}

func mustEncode(t *testing.T, value any) []byte {
	t.Helper()
	b, err := Encode(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWindowSelectionAndKeyRetirement(t *testing.T) {
	issuer := newID(t)
	signingSeed := sha256.Sum256([]byte("synthetic test signing key"))
	recipient, err := NewIdentity(signingSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	save := func(raw []byte) error { stored = bytes.Clone(raw); return nil }
	if err := recipient.ConfigureKeys(nil, save); err != nil {
		t.Fatal(err)
	}
	const boundary = int64(3000 * keyPeriod)
	card, err := recipient.Card(nil, 1, time.Unix(boundary+1, 0))
	if err != nil {
		t.Fatal(err)
	}
	deliver := func(created int64) Packet {
		t.Helper()
		p, err := issuer.Seal(card, Content{Text: "private fixture"}, MaxTTL, time.Unix(created, 0))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Within the allowed skew, the previous key is on the new card.
	old := deliver(boundary - 1)
	newer := deliver(boundary)
	earliest := deliver(boundary + 1 - MaxClockSkew)
	last := deliver(card.Expires - 1)
	for _, packet := range []Packet{old, newer, earliest, last} {
		pub, err := card.boxAt(packet.Created)
		if err != nil {
			t.Fatal(err)
		}
		k, err := recipient.keys.private(packet.Created / keyPeriod)
		if err != nil || !bytes.Equal(k.PublicKey().Bytes(), pub.Bytes()) {
			t.Fatal("wrong receive slot", err)
		}
	}
	before, _ := card.boxAt(old.Created)
	after, _ := card.boxAt(newer.Created)
	if bytes.Equal(before.Bytes(), after.Bytes()) {
		t.Fatal("reused keys across windows")
	}
	if _, err := issuer.Seal(card, Content{Text: "late"}, MaxTTL, time.Unix(card.Expires, 0)); err != ErrExpired {
		t.Fatal("expired card", err)
	}
	if _, err := recipient.Open(old, old.Expires-1); err != nil {
		t.Fatal("in-flight mail lost", err)
	}
	if _, err := recipient.Open(old, old.Expires); err != ErrExpired {
		t.Fatal("expired packet", err)
	}
	// Retire, then test at the *original* verification time. Expiry
	// validation alone cannot account for the following failure.
	oldKey := recipient.keys.slots[0].seed
	if !bytes.Contains(stored, oldKey[:]) || recipient.RetireKeys(boundary+MaxTTL) != nil ||
		bytes.Contains(stored, oldKey[:]) {
		t.Fatal("retired key persisted")
	}
	restarted, err := NewIdentity(signingSeed[:])
	if err != nil || restarted.ConfigureKeys(stored, save) != nil || restarted.ID != recipient.ID {
		t.Fatal("reopening window state", err)
	}
	if _, err := restarted.Open(old, old.Created); err != ErrAuth {
		t.Fatal("retired private key reconstructed", err)
	}
	if _, err := restarted.Open(newer, newer.Created); err != nil {
		t.Fatal("next window key lost", err)
	}
	if _, err := restarted.Open(last, last.Expires-1); err != nil {
		t.Fatal("mail outlived its contact card but was still valid", err)
	}
	if err := restarted.RetireKeys(last.Expires + keyPeriod); err != nil || len(stored) != 8 {
		t.Fatal("idle profile retained secrets", err)
	}
	if _, err := restarted.Card(nil, 2, time.Unix(boundary, 0)); err != ErrExpired {
		t.Fatal("clock rollback recreated forgotten keys", err)
	}
}

// Retain both receive keys under the same signing identity in the same
// time window. A different recipient ID, missing key or expired packet
// must not explain a rejection.
func TestFreshScheduleSeparatesCiphertextsWithinWindow(t *testing.T) {
	now := time.Unix(3000*keyPeriod+60, 0)
	sender := newID(t)
	signing := sha256.Sum256([]byte("one synthetic identity, two independent receive schedules"))
	var keys [2]hpke.PrivateKey
	var packets [2]Packet
	for i := range keys {
		receiver, err := NewIdentity(signing[:])
		if err != nil {
			t.Fatal(err)
		}
		card, err := receiver.Card(nil, int64(i+1), now)
		if err != nil {
			t.Fatal(err)
		}
		keys[i], err = receiver.receiveKey(now.Unix(), now.Unix())
		if err != nil {
			t.Fatal(err)
		}
		packets[i], err = sender.Seal(card, Content{Text: "synthetic handoff"}, MaxTTL, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	if packets[0].To != packets[1].To || bytes.Equal(keys[0].PublicKey().Bytes(), keys[1].PublicKey().Bytes()) {
		t.Fatal("expected one recipient and distinct receive keys")
	}

	// Check the same unmodified ciphertext and associated context with both
	// keys directly. A successful inbox receipt would not prove decryption.
	for i, packet := range packets {
		if err := packet.Verify(now.Unix()); err != nil {
			t.Fatal(err)
		}
		info, err := signedBytes("hpke", packet.Header)
		if err != nil {
			t.Fatal(err)
		}
		for j, key := range keys {
			plain, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, packet.Cipher)
			if i == j {
				if err != nil || !bytes.Contains(plain, []byte("synthetic handoff")) {
					t.Fatalf("matching key %d failed", i)
				}
			} else if err == nil || len(plain) != 0 {
				t.Fatalf("key %d opened ciphertext %d", j, i)
			}
		}
	}
}

// Keep a copy of the receive schedule as issued with the first card.
// Every tested packet uses the renewed card, including after the old expiry.
func TestRenewalOverlapPastCardExpiry(t *testing.T) {
	issued := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	renew := issued.AddDate(0, 0, 28)
	boundary := time.Date(2027, 1, 14, 0, 0, 0, 0, time.UTC)
	sender, current := newID(t), newID(t)
	old, err := current.Card(nil, 1, issued)
	if err != nil {
		t.Fatal(err)
	}
	// No signing credentials or later receive windows in the copy.
	prior := &Identity{ID: current.ID}
	prior.keys.slots = slices.Clone(current.keys.slots)
	next, err := current.Card(nil, 2, renew)
	if err != nil || next.Replaces(old) != nil {
		t.Fatal("invalid renewal", err)
	}
	expiry := time.Unix(old.Expires, 0).UTC()
	msg := Content{Text: "synthetic handoff"}
	if _, err := sender.Seal(old, msg, MaxTTL, expiry); err != ErrExpired {
		t.Fatal("old card accepted at expiry", err)
	}
	for _, at := range []time.Time{renew, expiry, boundary.Add(-time.Second), boundary} {
		packet, err := sender.Seal(next, msg, MaxTTL, at)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Open(packet, at.Unix()); err != nil || got.Text != msg.Text {
			t.Fatalf("%v: current recipient failed: %v", at, err)
		}
		got, err := prior.Open(packet, at.Unix())
		if at.Before(boundary) {
			if err != nil || got.Text != msg.Text {
				t.Fatalf("%v: expected a shared window: %v", at, err)
			}
		} else if err != ErrAuth || got.Text != "" {
			t.Fatalf("%v: expected an independent window: %v", at, err)
		}
		t.Logf("old card expires %s, created %s, prior schedule opens %t", expiry.Format(time.RFC3339), at.Format(time.RFC3339), err == nil)
	}
}

func TestScheduleBoundAndMalformedCards(t *testing.T) {
	id := newID(t)
	start := time.Unix(3000*keyPeriod, 0)
	for day := range 95 {
		now := start.Add(time.Duration(day) * 24 * time.Hour)
		c, err := id.Card(nil, int64(day+1), now)
		if err != nil || len(id.keys.slots) > maxWindows || id.CheckLocalCard(c) != nil {
			t.Fatalf("day %d: inconsistent key window %v", day, err)
		}
		if len(c.Box) != 5*boxSize && len(c.Box) != 6*boxSize {
			t.Fatalf("unbounded or incomplete schedule on day %d", day)
		}
		if day == 0 {
			reused := slices.Clone(c.Box)
			copy(reused[boxSize:], reused[:boxSize])
			for _, raw := range [][]byte{nil, c.Box[:32], c.Box[:len(c.Box)-1], append(slices.Clone(c.Box), 0), reused} {
				bad := c
				bad.Box = raw
				bad.Signature, err = id.sign("contact", bad.Address)
				if err != nil || bad.Verify(now.Unix()) == nil {
					t.Fatal("accepted signed but malformed key schedule", err)
				}
			}
		}
	}
}

func TestNoPrivateStatePublicationOnFailure(t *testing.T) {
	id := newID(t)
	for _, data := range [][]byte{{0}, make([]byte, 7), make([]byte, 9), bytes.Repeat([]byte{0xff}, 8),
		make([]byte, 8+40), make([]byte, 8+40*(maxWindows+1))} {
		if id.ConfigureKeys(data, func([]byte) error { return nil }) != ErrCorrupt {
			t.Fatal("invalid schedule accepted")
		}
	}
	calls := 0
	var retained []byte
	if err := id.ConfigureKeys(nil, func(raw []byte) error {
		calls++
		retained = raw
		return ErrBusy
	}); err != nil {
		t.Fatal(err)
	}
	card, err := id.Card(nil, 1, time.Now())
	if err != ErrBusy || len(card.Signature) != 0 || len(card.Box) != 0 ||
		len(id.keys.slots) != 0 || calls != 1 || !bytes.Equal(retained, make([]byte, len(retained))) {
		t.Fatal("state escaped after persistence failed", err)
	}
}
