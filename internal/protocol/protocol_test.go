package protocol

import (
	"bytes"
	"crypto/rand"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func newID(t *testing.T) *Identity {
	t.Helper()
	seed := make([]byte, 32)
	rand.Read(seed)
	i, err := NewIdentity(seed)
	if err != nil {
		t.Fatal(err)
	}
	return i
}
func TestCanonicalAndStrict(t *testing.T) {
	var q struct {
		Body string `json:"body"`
		A    int    `json:"a"`
	}
	for _, bad := range []string{
		`{"body":"one","body":"two"}`, `{"Body":"wrong case"}`, `{"extra":1}`, `{}{}`, `{"a":1.5}`, `{"body":"\ud800"}`,
		"{\"body\":\"\xff\"}",
	} {
		if Decode([]byte(bad), &q) == nil {
			t.Errorf("accepted malformed input %q", bad)
		}
	}
	if err := Decode([]byte(`{"body":"更多 <><","a":3}`), &q); err != nil {
		t.Fatal(err)
	}
	raw, err := Encode(q)
	if err != nil || string(raw) != `{"a":3,"body":"更多 <><"}` {
		t.Fatal(string(raw), err)
	}
	if DecodeCanonical(append([]byte(" "), raw...), &q) == nil {
		t.Fatal("non-canonical frame")
	}
	if DecodeCanonical(raw, &q) != nil {
		t.Fatal("canonical frame rejected")
	}
	if Code(errors.New("synthetic private error")) != "internal" {
		t.Fatal("error leaked")
	}
}
func TestContactPinsAndValidity(t *testing.T) {
	a := newID(t)
	now := time.Now()
	c, err := a.Card([]string{"127.0.0.1:7101"}, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	initial, _ := a.Card(nil, 1, now)
	if err := c.Replaces(initial); err != nil {
		t.Fatal(err)
	}
	if initial.Replaces(c) == nil {
		t.Fatal("older revision replaced a card")
	}
	fork, _ := a.Card(nil, 2, now)
	if fork.Replaces(c) == nil {
		t.Fatal("equivocation")
	}
	if c.Verify(c.Expires) != ErrExpired {
		t.Fatal("expired")
	}
	c.Endpoints[0] = "127.0.0.1:7102"
	if c.Verify(now.Unix()) == nil {
		t.Fatal("unsigned change")
	}
	for _, ep := range []string{"example.test:3000", "0.0.0.0:1234", "127.0.0.1:0", "[ff02::1234]:8000", "[fe80::1%zone]:80", "[::ffff:127.0.0.1]:80", "169.254.1.1:80"} {
		if ValidEndpoint(ep) {
			t.Error("unexpected endpoint", ep)
		}
	}
}
func TestSealedEvidenceAndReceipt(t *testing.T) {
	a, b, c := newID(t), newID(t), newID(t)
	now := time.Now()
	dest, _ := b.Card(nil, 1, now)
	record, err := a.Record("fact", "sapphire synthetic marker", []string{"demo"}, now)
	if err != nil {
		t.Fatal(err)
	}
	content := Content{Text: "请检查", Records: []Record{record}}
	pkt, err := a.Seal(dest, content, 3600, now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := a.Seal(dest, content, 3600, now)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pkt.Cipher, other.Cipher) || pkt.ID() == other.ID() {
		t.Fatal("non-random encryption")
	}
	if (len(pkt.Cipher)-sealOverhead)%1024 != 0 {
		t.Fatal("padding")
	}
	raw, err := Encode(pkt)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{record.Text, record.ID, content.Text, record.Tags[0]} {
		if bytes.Contains(raw, []byte(value)) {
			t.Fatal("cleartext disclosure")
		}
	}
	plain, err := b.Open(pkt, now.Unix())
	if err != nil || !reflect.DeepEqual(plain, content) {
		t.Fatal(err)
	}
	if _, err := c.Open(pkt, now.Unix()); err == nil {
		t.Fatal("wrong recipient")
	}
	if _, err := b.Open(pkt, pkt.Expires); err != ErrExpired {
		t.Fatal("expired mail")
	}
	for _, mutate := range []func(*Packet){
		func(q *Packet) { q.From = c.ID }, func(q *Packet) { q.To = a.ID }, func(q *Packet) { q.Expires++ },
		func(q *Packet) { q.Cipher[33] ^= 1 }, func(q *Packet) { q.Signature[0] ^= 1 },
	} {
		q := pkt
		q.Cipher = slices.Clone(q.Cipher)
		q.Signature = slices.Clone(q.Signature)
		mutate(&q)
		if _, err := b.Open(q, now.Unix()); err == nil {
			t.Fatal("accepted altered packet")
		}
	}
	ack, err := b.Receipt(pkt, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := ack.Verify(pkt.ID(), pkt.Header, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if ack.Verify(other.ID(), other.Header, now.Unix()) == nil {
		t.Fatal("unrelated packet")
	}
	ack.At++
	if ack.Verify(pkt.ID(), pkt.Header, now.Unix()) == nil {
		t.Fatal("forged time")
	}
	content.Records[0].Text = "substitution"
	if _, err := a.Seal(dest, content, 3600, now); err == nil {
		t.Fatal("unsigned content")
	}
	if _, err := c.Seal(dest, Content{Records: []Record{record}}, 3600, now); err == nil {
		t.Fatal("hidden reshare")
	}
}

func TestBoundaries(t *testing.T) {
	id := newID(t)
	for _, text := range []string{"\t", "\x00", strings.Repeat("x", MaxRecordBytes+1), "api_key=" + strings.Repeat("z", 24), strings.Repeat("d", 64), "/" + "home/synthetic/config"} {
		if _, err := id.Record("note", text, nil, time.Now()); err == nil {
			t.Error("private or invalid material accepted")
		}
	}
	if err := (Request{Op: "find", ID: id.ID, Peer: id.ID}).Validate(); err == nil {
		t.Fatal("unrelated field")
	}
	if err := (Request{Op: "remember"}).Validate(); err == nil {
		t.Fatal("remote memory API")
	}
	if err := (Request{Op: "deliver"}).Validate(); err == nil {
		t.Fatal("missing body")
	}
}

func FuzzWire(f *testing.F) {
	f.Add([]byte(`{"op":"fetch","peer":"test"}`))
	f.Add([]byte(`{"op":"find","op":"put"}`))
	f.Add([]byte(`{"text":"Four?","work":{"kind":"request","memory":"session","v":1}}`))
	f.Add([]byte(`{"text":"review","work":{"kind":"command","v":1}}`))
	f.Add([]byte(`{"reply_to":"` + strings.Repeat("a", 64) + `","work":{"kind":"agree","v":1}}`))
	f.Add([]byte(`{"text":"review","work":{"kind":"notice","kind":"request","v":1}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var req Request
		if DecodeCanonical(raw, &req) == nil {
			encoded, err := Encode(req)
			if err != nil || !bytes.Equal(encoded, raw) {
				t.Fatal("non-roundtrip")
			}
			_ = req.Validate()
		}
		var c Content
		if DecodeCanonical(raw, &c) == nil && c.Work != nil && c.Validate("", 0) == nil {
			if len(c.Records) != 0 || c.Work.V != 1 || !bytes.Equal(mustEncode(t, c), raw) {
				t.Fatal("invalid work content")
			}
			switch c.Work.Kind {
			case "notice", "request", "command", "proposal":
				if c.Text == "" || c.ReplyTo != "" && c.Work.Kind != "notice" {
					t.Fatal("invalid text or linked notice")
				}
			case "agree", "decline", "withdraw":
				if !ValidID(c.ReplyTo) || c.Text != "" || c.Work.Memory != "" {
					t.Fatal("invalid decision shape")
				}
			default:
				t.Fatal("unknown work kind")
			}
		}
	})
}
