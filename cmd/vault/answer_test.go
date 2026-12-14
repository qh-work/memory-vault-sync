package main

import (
	"bytes"
	"encoding/json/jsontext"
	"maps"
	"strings"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestVerifyAnswerWithoutProfile(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	author, err := p.NewIdentity(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	const question = "Tray A\n How many? "
	c := p.AnswerClaim{
		V: 1, From: author.ID, To: p.RandomID(), ReplyTo: p.RandomID(), QuestionSHA256: p.Digest([]byte(question)),
		Rule: "example/v1", Statement: "available_upper_bound=0", AsOf: now - 5, Expires: now + 300,
	}
	a, err := author.SignAnswer(c, now)
	if err != nil {
		t.Fatal(err)
	}
	var input answerCheck
	input.Answer = *a
	e := &input.Expected
	e.From, e.To, e.ReplyTo, e.Question, e.Rule, e.MaxAge = c.From, c.To, c.ReplyTo, question, c.Rule, 60
	data, err := p.Encode(input)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"verify-answer"}, bytes.NewReader(data), &out); err != nil {
		t.Fatal(err)
	}
	want, _ := p.Encode(map[string]any{
		"authority": "untrusted_evidence_only", "executable": false, "untrusted": true,
		"ok": true, "statement": c.Statement, "as_of": c.AsOf, "expires": c.Expires,
	})
	if !bytes.Equal(out.Bytes(), append(want, '\n')) {
		t.Fatal("unexpected verification output")
	}
	// Start from the accepted proof. Remove the member on the wire, rather
	// than setting the Go field to zero and accidentally encoding it again.
	for _, tc := range []struct {
		name string
		raw  string
		want error
	}{
		{"missing_as_of", "", errUndated},
		{"null_as_of", "null", p.ErrInvalid},
		{"zero_as_of", "0", p.ErrInvalid},
		{"malformed_as_of", `"unknown"`, p.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire map[string]map[string]jsontext.Value
			if err := p.Decode(data, &wire); err != nil || wire["answer"]["as_of"] == nil {
				t.Fatal("control must contain the signed timestamp")
			}
			if tc.raw == "" {
				delete(wire["answer"], "as_of")
			} else {
				wire["answer"]["as_of"] = jsontext.Value(tc.raw)
			}
			b, err := p.Encode(wire)
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			err = verifyAnswer(bytes.NewReader(b), &got, func() time.Time { return time.Unix(now, 0) })
			if err != tc.want || got.Len() != 0 {
				t.Fatalf("verify-answer returned %v and %d bytes, want %v and no output", err, got.Len(), tc.want)
			}
			if tc.raw == "" {
				checkIncomplete(t, wire)
			}
		})
	}
	reject := func(line string, unix int64) {
		t.Helper()
		out.Reset()
		err := verifyAnswer(strings.NewReader(line), &out, func() time.Time { return time.Unix(unix, 0) })
		if err == nil || out.Len() != 0 {
			t.Fatal("invalid input reached the host")
		}
	}
	raw := string(data)
	reject(raw, c.AsOf-1)
	reject(raw, c.AsOf+e.MaxAge+1)
	reject(raw, c.Expires)
	reject(raw+" {}", now)
	reject(raw+strings.Repeat(" ", p.MaxFrame), now)
	reject(`{"now":1,`+raw[1:], now)
	reject(strings.Replace(raw, `"max_age":60`, `"max_age":1,"max_age":60`, 1), now)
	reject(strings.Replace(raw, `"max_age":60`, `"max_age":null`, 1), now)
	reject(strings.Replace(raw, "How many? ", "How many?", 1), now)
	reject(strings.Replace(raw, "=0", "=1", 1), now)
	for _, field := range []string{"from", "to", "reply_to", "question", "rule", "max_age"} {
		fields := map[string]any{"from": c.From, "to": c.To, "reply_to": c.ReplyTo, "question": question, "rule": c.Rule, "max_age": 60}
		delete(fields, field)
		b, err := p.Encode(map[string]any{"answer": a, "expected": fields})
		if err != nil {
			t.Fatal(err)
		}
		reject(string(b), now)
	}
	if err := run(t.Context(), []string{"verify-answer", "--profile", "test"}, nil, &out); err != p.ErrInvalid {
		t.Fatal("offline verifier accepted profile flags")
	}
}

// With the timestamp gone, further missing or null fields in either
// object must keep the general invalid result.
func checkIncomplete(t *testing.T, wire map[string]map[string]jsontext.Value) {
	t.Helper()
	for part, fields := range wire {
		for name := range fields {
			bad := maps.Clone(wire)
			bad[part] = maps.Clone(fields)
			delete(bad[part], name)
			for _, kind := range []string{"missing", "null"} {
				if kind == "null" {
					bad[part][name] = jsontext.Value("null")
				}
				b, err := p.Encode(bad)
				if err != nil {
					t.Fatal(err)
				}
				var got bytes.Buffer
				if err := verifyAnswer(bytes.NewReader(b), &got, time.Now); err != p.ErrInvalid || got.Len() != 0 {
					t.Fatalf("%s %s.%s returned %v and %d bytes", kind, part, name, err, got.Len())
				}
			}
		}
	}
}
