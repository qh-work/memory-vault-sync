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
	got, err := recipient.Open(vector.Packet, now)
	if err != nil || !reflect.DeepEqual(got, vector.Content) {
		t.Fatal("vector mismatch", err)
	}
	if err := vector.Receipt.Verify(vector.Packet.ID(), vector.Packet.Header, now); err != nil {
		t.Fatal(err)
	}
}
