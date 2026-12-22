package vault

import (
	"bytes"
	"os"
	"strings"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestHandoffValidation(t *testing.T) {
	for _, h := range []Handoff{
		{Item: "HF-17", Revision: 1, State: "active", Summary: "Draft", Next: "Review"},
		{Item: "HF-17", Revision: 2, State: "paused"},
		{Item: "HF-17", Revision: 3, State: "cancelled"},
		{Item: "HF-17", Revision: 4, State: "done", Summary: "已完成"},
	} {
		_, err := h.Statement()
		check(t, err)
	}
	for _, h := range []Handoff{
		{Item: "HF-17", Revision: 1, State: "active"},
		{Item: "HF-17", Revision: 1, State: "cancelled", Next: "send"},
		{Item: "HF-17", Revision: 1, State: "cancelled", Summary: "10 o'clock"},
		{Item: "HF-17", Revision: 1, State: "paused", Next: "send"},
		{Item: "HF-17", Revision: 1, State: "done", Next: "send"},
		{Item: "HF-17", Revision: 0, State: "done"},
		{Item: "HF-17", Revision: 1, State: "execute"},
		{Item: "HF-17", Revision: 1, State: "done", Summary: strings.Repeat("x", 1025)},
		{Item: "HF-17", Revision: 1, State: "done", Summary: "/Users/test/private"},
		{Item: "HF-17 ", Revision: 1, State: "done"},
	} {
		if _, err := h.Statement(); err == nil {
			t.Fatalf("invalid checkpoint accepted: %+v", h)
		}
	}
}

func TestHandoffFloorSurvivesRestartAndKeepsAuthorsSeparate(t *testing.T) {
	f := world()
	a, b, c := f.node(t), f.node(t), f.node(t)
	s := Handoff{Item: "review-test-2026", Revision: 1, State: "active", Summary: "unpublished synthetic draft"}
	check(t, b.pinHandoff(a.ID(), s))
	check(t, b.pinHandoff(a.ID(), s))
	changed := s
	changed.Summary = "different"
	want(t, b.pinHandoff(a.ID(), changed), p.ErrConflict)
	end := Handoff{Item: s.Item, Revision: 3, State: "cancelled"}
	check(t, b.pinHandoff(a.ID(), end))
	b.restart(t)
	want(t, b.pinHandoff(a.ID(), s), p.ErrConflict)
	check(t, b.pinHandoff(c.ID(), s))
	check(t, b.pinHandoff(a.ID(), end))
	if b.status(t).Memories != 0 {
		t.Fatal("handoff became a searchable note")
	}
	raw, err := os.ReadFile(b.path)
	check(t, err)
	if bytes.Contains(raw, []byte(s.Item)) || bytes.Contains(raw, []byte(s.Summary)) {
		t.Fatal("cleartext handoff")
	}
}

func TestHandoffVerifiedForThisItemOnly(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	q := HandoffQuery{Item: "paper-148"}
	packet := p.RandomID()
	now := f.now.Load()
	sign := func(h Handoff) *p.SignedAnswer {
		raw, err := p.Encode(h)
		check(t, err)
		ans, err := a.self.SignAnswer(p.AnswerClaim{V: 1, From: a.ID(), To: b.ID(), ReplyTo: packet, QuestionSHA256: p.Digest([]byte(q.question())), Rule: handoffRule, Statement: string(raw), AsOf: now, Expires: now + 90}, now)
		check(t, err)
		return ans
	}
	h := Handoff{Item: q.Item, Revision: 3, State: "cancelled"}
	ans := sign(h)
	got, err := b.checkHandoffAnswer(a.ID(), packet, q, *ans)
	check(t, err)
	if got.Handoff != h {
		t.Fatal("wrong snapshot")
	}
	reject := func(id string, query HandoffQuery, x *p.SignedAnswer, wantErr error) {
		t.Helper()
		got, err := b.checkHandoffAnswer(a.ID(), id, query, *x)
		want(t, err, wantErr)
		if got != (HandoffResult{}) {
			t.Fatal("status returned on failed verification")
		}
	}
	reject(p.RandomID(), q, ans, p.ErrAuth)
	reject(packet, HandoffQuery{Item: "paper-149"}, ans, p.ErrAuth)
	reject(packet, HandoffQuery{Item: q.Item, MinRevision: 4}, ans, p.ErrConflict)
	reject(packet, q, sign(Handoff{Item: "wrong", Revision: 4, State: "done"}), p.ErrInvalid)
	reject(packet, q, sign(Handoff{Item: q.Item, Revision: 2, State: "active", Summary: "falsely fresh"}), p.ErrConflict)
	reject(packet, q, sign(Handoff{Item: q.Item, Revision: 3, State: "active", Summary: "falsely fresh"}), p.ErrConflict)
	reject(packet, q, sign(Handoff{Item: q.Item, Revision: 4, State: "cancelled", Next: "continue"}), p.ErrInvalid)
	f.now.Add(90)
	reject(packet, q, ans, p.ErrExpired)
}
