package protocol

import (
	"bytes"
	"crypto/ed25519"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	answerQuestion = "  Café 蓝杯够四个吗？🍵\n"
	answerTime     = 1800000000
)

func answerFixture(t *testing.T, from, to *Identity) *SignedAnswer {
	t.Helper()
	a, err := from.SignAnswer(AnswerClaim{
		V: 1, From: from.ID, To: to.ID, ReplyTo: RandomID(),
		QuestionSHA256: Digest([]byte(answerQuestion)), Rule: "Stock/v1.0_A-b",
		Statement: "够", AsOf: answerTime, Expires: answerTime + 600,
	}, answerTime)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAnswerOfflineVerification(t *testing.T) {
	alice, bob := newID(t), newID(t)
	a := answerFixture(t, alice, bob)
	raw := mustEncode(t, a)
	var offline SignedAnswer
	if DecodeCanonical(raw, &offline) != nil || !reflect.DeepEqual(&offline, a) ||
		bytes.Contains(raw, []byte("Café")) || !bytes.Contains(raw, []byte("\"question_sha256\"")) {
		t.Fatal("offline answer encoding")
	}
	check := func(answer SignedAnswer, expected AnswerClaim, q string, age, now int64, want error) {
		t.Helper()
		if got := answer.Verify(expected.From, expected.To, expected.ReplyTo, q, expected.Rule, age, now); got != want {
			t.Fatalf("Verify = %v, want %v", got, want)
		}
	}
	c := a.AnswerClaim
	check(offline, c, answerQuestion, 1, c.AsOf, nil)
	check(offline, c, answerQuestion, 1, c.AsOf+1, nil)
	check(offline, c, answerQuestion, 1, c.AsOf+2, ErrExpired)
	check(offline, c, answerQuestion, 86400, c.AsOf-1, ErrExpired)
	check(offline, c, answerQuestion, 86400, c.Expires-1, nil)
	check(offline, c, answerQuestion, 86400, c.Expires, ErrExpired)
	for _, age := range []int64{-1, 0, 86401} {
		check(offline, c, answerQuestion, age, c.AsOf, ErrInvalid)
	}
	for _, mutate := range []func(*AnswerClaim){
		func(c *AnswerClaim) { c.From = RandomID() },
		func(c *AnswerClaim) { c.To = RandomID() },
		func(c *AnswerClaim) { c.ReplyTo = RandomID() },
		func(c *AnswerClaim) { c.Rule = strings.ToLower(c.Rule) },
	} {
		wrong := c
		mutate(&wrong)
		check(offline, wrong, answerQuestion, 1, c.AsOf, ErrAuth)
	}
	for _, q := range []string{strings.TrimSpace(answerQuestion), strings.ReplaceAll(answerQuestion, "é", "e\u0301")} {
		check(offline, c, q, 1, c.AsOf, ErrAuth)
	}
	check(offline, c, " \t", 1, c.AsOf, ErrInvalid)
	check(offline, c, strings.Repeat("x", MaxMessageBytes+1), 1, c.AsOf, ErrInvalid)
	check(offline, c, strings.Repeat("a", 64), 1, c.AsOf, ErrPrivate)

	for _, pos := range []int{0, publicSize, publicSize + ed25519.SignatureSize} {
		bad := offline
		bad.Signature = bytes.Clone(offline.Signature)
		bad.Signature[pos] ^= 1
		check(bad, c, answerQuestion, 1, c.AsOf, ErrAuth)
	}
	bad := offline
	bad.Statement = "No"
	check(bad, c, answerQuestion, 1, c.AsOf, ErrAuth)
	sig, err := alice.sign("memory", c)
	if err != nil {
		t.Fatal(err)
	}
	check(SignedAnswer{c, sig}, c, answerQuestion, 1, c.AsOf, ErrAuth)
	if !verify(c.From, "answer-v1", c, a.Signature) {
		t.Fatal("unexpected signing domain")
	}
}

func TestAnswerClaimLimits(t *testing.T) {
	alice, bob := newID(t), newID(t)
	c := answerFixture(t, alice, bob).AnswerClaim
	if a, err := bob.SignAnswer(c, c.AsOf); err != ErrAuth || a != nil {
		t.Fatal("signed for a different identity")
	}
	for _, now := range []int64{c.AsOf - 1, c.Expires} {
		if a, err := alice.SignAnswer(c, now); err != ErrExpired || a != nil {
			t.Fatal("signed outside the claim lifetime")
		}
	}
	for _, duration := range []int64{1, 86400} {
		good := c
		good.Expires = good.AsOf + duration
		good.Statement, good.Rule = strings.Repeat("🍵", 512), strings.Repeat("z", 96)
		a, err := alice.SignAnswer(good, good.AsOf)
		if err != nil || a.Verify(c.From, c.To, c.ReplyTo, answerQuestion, good.Rule, 86400, good.Expires-1) != nil {
			t.Fatal("valid boundary claim rejected", err)
		}
	}
	for name, mutate := range map[string]func(*AnswerClaim){
		"version":         func(c *AnswerClaim) { c.V++ },
		"self":            func(c *AnswerClaim) { c.To = c.From },
		"destination":     func(c *AnswerClaim) { c.To = "" },
		"reply":           func(c *AnswerClaim) { c.ReplyTo = strings.Repeat("F", 64) },
		"digest":          func(c *AnswerClaim) { c.QuestionSHA256 = "bad" },
		"empty question":  func(c *AnswerClaim) { c.QuestionSHA256 = Digest(nil) },
		"time":            func(c *AnswerClaim) { c.AsOf = 0 },
		"empty interval":  func(c *AnswerClaim) { c.Expires = c.AsOf },
		"long interval":   func(c *AnswerClaim) { c.Expires = c.AsOf + 86401 },
		"long statement":  func(c *AnswerClaim) { c.Statement = strings.Repeat("🍵", 512) + "x" },
		"empty statement": func(c *AnswerClaim) { c.Statement = " \t" },
		"invalid UTF-8":   func(c *AnswerClaim) { c.Statement = "\xff" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := c
			mutate(&bad)
			if a, err := alice.SignAnswer(bad, answerTime); a != nil || err != ErrInvalid {
				t.Fatal("accepted invalid claim", err)
			}
		})
	}
	for _, rule := range []string{"", "-name", "_name", ".name", "/name", "rule 1", "规则", "a\n", strings.Repeat("x", 97)} {
		bad := c
		bad.Rule = rule
		if a, err := alice.SignAnswer(bad, c.AsOf); a != nil || err != ErrInvalid {
			t.Fatal("accepted invalid rule", err)
		}
	}
	for _, field := range []string{"rule", "statement"} {
		bad := c
		if field == "rule" {
			bad.Rule = strings.Repeat("d", 64)
		} else {
			bad.Statement = "api_key=synthetic-value"
		}
		if a, err := alice.SignAnswer(bad, c.AsOf); a != nil || err != ErrPrivate {
			t.Fatal("privacy filter", field, err)
		}
	}
}

func TestAnswerEnvelope(t *testing.T) {
	alice, bob, other := newID(t), newID(t), newID(t)
	a := answerFixture(t, alice, bob)
	now := time.Unix(answerTime, 0)
	card, err := bob.Card(nil, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	c := Content{Work: &Work{V: 1, Kind: "notice"}, ReplyTo: a.ReplyTo, Answer: a}
	pkt, err := alice.Seal(card, c, 600, now)
	if err != nil {
		t.Fatal(err)
	}
	raw := mustEncode(t, pkt)
	for _, hidden := range []string{a.QuestionSHA256, a.Statement, a.ReplyTo, a.Rule, "\"answer\""} {
		if bytes.Contains(raw, []byte(hidden)) {
			t.Fatal("answer disclosed outside encrypted content")
		}
	}
	got, err := bob.Open(pkt, a.Expires-1)
	if err != nil || !reflect.DeepEqual(got, c) {
		t.Fatal("answer round trip", err)
	}
	// The packet permits clock skew. The statement inside it does not.
	if pkt.Verify(a.AsOf-1) != nil {
		t.Fatal("packet should still be valid under transport skew")
	}
	for _, when := range []int64{a.AsOf - 1, a.Expires} {
		if got, err := bob.Open(pkt, when); err != ErrExpired || got.Answer != nil {
			t.Fatal("returned an inactive answer", err)
		}
	}
	for _, bad := range []Content{
		{Answer: a, ReplyTo: a.ReplyTo, Text: "legacy"},
		{Answer: a, ReplyTo: a.ReplyTo, Work: &Work{V: 2, Kind: "notice"}},
		{Answer: a, ReplyTo: a.ReplyTo, Work: &Work{V: 1, Kind: "request"}},
		{Answer: a, ReplyTo: a.ReplyTo, Work: &Work{V: 1, Kind: "agree"}},
		{Answer: a, ReplyTo: a.ReplyTo, Work: &Work{V: 1, Kind: "notice", Memory: "session"}},
		{Answer: a, ReplyTo: a.ReplyTo, Work: c.Work, Text: "extra"},
		{Answer: a, ReplyTo: a.ReplyTo, Work: c.Work, Records: []Record{{}}},
		{Answer: a, Work: c.Work},
		{Answer: a, Work: c.Work, ReplyTo: RandomID()},
	} {
		if bad.CheckWork() != ErrInvalid || bad.Validate(alice.ID, answerTime) != ErrInvalid {
			t.Fatal("invalid answer shape")
		}
	}
	// A separately signed claim may still disagree with the carrying packet.
	for name, mutate := range map[string]func(*AnswerClaim){
		"sender":      func(c *AnswerClaim) { c.From = other.ID },
		"recipient":   func(c *AnswerClaim) { c.To = other.ID },
		"link":        func(c *AnswerClaim) { c.ReplyTo = RandomID() },
		"observation": func(c *AnswerClaim) { c.AsOf++ },
		"shorter":     func(c *AnswerClaim) { c.Expires-- },
		"longer":      func(c *AnswerClaim) { c.Expires++ },
		"statement":   func(c *AnswerClaim) {},
	} {
		t.Run(name, func(t *testing.T) {
			claim := a.AnswerClaim
			mutate(&claim)
			signer := alice
			if name == "sender" {
				signer = other
			}
			wrong, err := signer.SignAnswer(claim, answerTime+1)
			if err != nil {
				t.Fatal(err)
			}
			if name == "statement" {
				wrong.Statement = "changed after signing"
			}
			bad := c
			bad.Answer = wrong
			if _, err := alice.Seal(card, bad, 600, now); err == nil {
				t.Fatal("sealed mismatched answer")
			}
			p, err := alice.sealValue(card, bad, 600, now, "hpke")
			if err != nil {
				t.Fatal(err)
			}
			if got, err := bob.Open(p, answerTime+1); err == nil || got.Answer != nil {
				t.Fatal("opened mismatched answer")
			}
		})
	}
}
