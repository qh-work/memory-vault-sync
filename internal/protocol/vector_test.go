package protocol

import (
	"bytes"
	"crypto/sha256"
	"os"
	"reflect"
	"testing"
)

func TestPublicEnvelopeVector(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Seed    []byte  `json:"seed"`
		Card    Card    `json:"card"`
		Content Content `json:"content"`
		Packet  Packet  `json:"packet"`
		Receipt Receipt `json:"receipt"`
	}
	if err := DecodeCanonical(bytes.TrimSuffix(raw, []byte("\n")), &vector); err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("Memory Vault public fixture recipient"))
	recipient, err := NewIdentity(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	const now = 1800000001
	if vector.Card.ID != recipient.ID || vector.Card.Verify(now) != nil {
		t.Fatal("card mismatch")
	}
	// The fixture deliberately publishes one synthetic decryption seed.
	// The long-term signing seed alone must not open recorded mail.
	if _, err := recipient.Open(vector.Packet, now); err != ErrAuth {
		t.Fatal("envelope opened from long-term seed", err)
	}
	if len(vector.Seed) != 32 {
		t.Fatal("missing test window seed")
	}
	recipient.keys.slots = []windowKey{{index: vector.Packet.Created / keyPeriod, seed: [32]byte(vector.Seed)}}
	got, err := recipient.Open(vector.Packet, now)
	if err != nil || !reflect.DeepEqual(got, vector.Content) {
		t.Fatal("vector mismatch", err)
	}
	if err := vector.Receipt.Verify(vector.Packet.ID(), vector.Packet.Header, now); err != nil {
		t.Fatal(err)
	}
}
