package protocol

import (
	"bytes"
	"crypto/ed25519"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWorkShapes(t *testing.T) {
	id := strings.Repeat("a", 64)
	check := func(c Content, want error) {
		t.Helper()
		if got := c.CheckWork(); got != want {
			t.Fatalf("CheckWork(%+v) = %v, want %v", *c.Work, got, want)
		}
		if got := c.Validate("", 0); got != want {
			t.Fatalf("Validate(%+v) = %v, want %v", *c.Work, got, want)
		}
	}
	for _, kind := range []string{"notice", "request", "command", "proposal", "agree", "decline", "withdraw"} {
		c := Content{Work: &Work{V: 1, Kind: kind}}
		check(c, ErrInvalid)
		c.Text, c.ReplyTo = "review me", id
		if kind == "notice" {
			check(c, nil)
			c.ReplyTo = strings.ToUpper(id)
		}
		check(c, ErrInvalid)
		switch kind {
		case "agree", "decline", "withdraw":
			c.Text = ""
			c.ReplyTo = strings.ToUpper(id)
			check(c, ErrInvalid)
			c.ReplyTo = id
		default:
			c.ReplyTo = ""
		}
		check(c, nil)
		c.Records = []Record{{}}
		check(c, ErrInvalid)
		c.Records = nil
		for _, hint := range []string{"session", "review", "save"} {
			c.Work.Memory = hint
			if (kind == "notice" || kind == "request") && hint != "save" {
				check(c, nil)
			} else {
				check(c, ErrInvalid)
			}
		}
	}
	for _, w := range []Work{{Kind: "notice"}, {V: 2, Kind: "notice"}, {V: 1}, {V: 1, Kind: "Notice"}, {V: 1, Kind: "consensus"}} {
		check(Content{Text: "test", Work: &w}, ErrInvalid)
	}
	for _, s := range []string{"\t", "\x00", "\xff", strings.Repeat("字", MaxMessageBytes/3+1)} {
		check(Content{Text: s, Work: &Work{V: 1, Kind: "command"}}, ErrInvalid)
	}
	check(Content{Text: "api_key=synthetic-value", Work: &Work{V: 1, Kind: "request"}}, ErrPrivate)
}

func TestWorkCanonical(t *testing.T) {
	if (Content{}).CheckWork() != nil || (Content{}).Validate("", 0) != ErrInvalid {
		t.Fatal("changed legacy validation")
	}
	plain := Content{Text: "command"}
	if string(mustEncode(t, plain)) != `{"text":"command"}` {
		t.Fatal("changed legacy wire encoding")
	}
	c := Content{Text: "test", Work: &Work{V: 1, Kind: "notice", Memory: "review"}}
	if string(mustEncode(t, c)) != `{"text":"test","work":{"kind":"notice","memory":"review","v":1}}` {
		t.Fatal("unexpected work encoding")
	}
	for _, w := range []string{
		`null`, `{"kind":"notice","v":1,"v":1}`, `{"Kind":"notice","v":1}`,
		`{"kind":"notice","memory":"","v":1}`, `{"kind":"notice","save":true,"v":1}`,
		`{"v":1,"kind":"notice"}`, `{"kind":"notice","v":"1"}`,
	} {
		if DecodeCanonical([]byte(`{"text":"test","work":`+w+`}`), &Content{}) != ErrInvalid {
			t.Fatal("accepted malformed work", w)
		}
	}
}

func TestWorkSealedAndBounded(t *testing.T) {
	a, b := newID(t), newID(t)
	now := time.Unix(1800000000, 0)
	card, err := b.Card(nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	c := Content{Text: "x", Work: &Work{V: 1, Kind: "request", Memory: "session"}}
	room := 1024 - 4 - len(mustEncode(t, c))
	c.Text += strings.Repeat("x", room)
	for _, extra := range []int{0, 1} {
		c.Text += strings.Repeat("x", extra)
		p, err := a.Seal(card, c, 600, now)
		if err != nil || len(p.Cipher) != MinCiphertext+extra*1024 {
			t.Fatal("unexpected padding", len(p.Cipher), err)
		}
	}
	// Six JSON bytes per input byte exercises the maximum escaping overhead.
	c.Text = strings.Repeat("\x01", MaxMessageBytes)
	p, err := a.Seal(card, c, 600, now)
	if err != nil || len(p.Cipher) > MaxCiphertext {
		t.Fatal("maximum text rejected", err)
	}
	if _, err := a.Seal(card, Content{Text: c.Text + "x", Work: c.Work}, 600, now); err != ErrInvalid {
		t.Fatal("oversized text", err)
	}
	got, err := b.Open(p, now.Unix())
	if err != nil || !reflect.DeepEqual(got, c) {
		t.Fatal("work round trip", err)
	}
	raw := mustEncode(t, p)
	for _, key := range []string{`"work"`, `"request"`, `"session"`} {
		if bytes.Contains(raw, []byte(key)) {
			t.Fatal("cleartext work metadata", key)
		}
	}
	var legacy struct {
		Text string `json:"text,omitempty"`
	}
	if err := b.openValue(p, now.Unix(), "hpke", &legacy); err != ErrInvalid {
		t.Fatal("legacy decoder silently dropped work", err)
	}
	for _, pos := range []int{publicSize, publicSize + ed25519.SignatureSize} {
		q := p
		q.Signature = bytes.Clone(p.Signature)
		q.Signature[pos] ^= 1
		if _, err := b.Open(q, now.Unix()); err != ErrAuth {
			t.Fatal("accepted altered signature", pos, err)
		}
	}
	// A valid sender signature cannot attach a memory to a work message.
	record, err := a.Record("note", "test record", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	c.Text, c.Records = "test", []Record{record}
	if _, err := a.Seal(card, c, 600, now); err != ErrInvalid {
		t.Fatal("sent an attachment with work", err)
	}
	q, err := a.sealValue(card, c, 600, now, "hpke")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(q, now.Unix()); err != ErrInvalid {
		t.Fatal("received an attachment with work", err)
	}
}

func TestWorkDecisionBinding(t *testing.T) {
	a, b := newID(t), newID(t)
	now := time.Unix(1800000000, 0)
	card, err := b.Card(nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	reply := Content{ReplyTo: RandomID(), Work: &Work{V: 1, Kind: "agree"}}
	yes, err := a.Seal(card, reply, 600, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.Open(yes, now.Unix())
	if err != nil || !reflect.DeepEqual(got, reply) || bytes.Contains(mustEncode(t, yes), []byte(reply.ReplyTo)) {
		t.Fatal("encrypted decision", err)
	}
	saved, err := b.Receipt(yes, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	reply.Work.Kind = "decline"
	no, err := a.Seal(card, reply, 600, now)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Verify(no.ID(), no.Header, now.Unix()) != ErrAuth {
		t.Fatal("reused receipt across decisions")
	}
	no.Signature = yes.Signature
	if _, err := b.Open(no, now.Unix()); err != ErrAuth {
		t.Fatal("reused signature across decisions", err)
	}
}
