package vault

import (
	"context"
	"strings"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func TestReplyHandlesBindRequestAcrossRestartAndDroppedReceipt(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	ask := Post{To: b.ID(), Request: p.RandomID(), Text: "four?", TTL: 600, Work: &p.Work{V: 1, Kind: "request"}}
	first, err := a.Send(ask)
	check(t, err)
	var ciphertext []byte
	a.network = transportFunc(func(ctx context.Context, dest p.Card, r p.Request) (p.Response, error) {
		ciphertext, _ = p.Encode(r.Packet)
		res, err := a.call(ctx, dest, r)
		check(t, err)
		if res.Receipt == nil {
			t.Fatal("no receipt")
		}
		return p.Response{}, p.ErrOffline
	})
	a.retry(t, first.ID, "queued")
	a.restart(t)
	b.restart(t)
	again, err := a.Send(ask)
	check(t, err)
	if first.ID != again.ID || first.Ref != again.Ref || len(first.Ref) != 22 || strings.Contains(string(ciphertext), first.Ref) {
		t.Fatal("request handle changed or leaked onto wire")
	}
	ask.Text, ask.Request = "eight?", p.RandomID()
	second, err := a.Send(ask)
	check(t, err)
	a.retry(t, second.ID, "saved")
	mail, err := b.ReceiveActive(0, 2)
	check(t, err)
	if len(mail) != 2 || len(mail[0].Ref) != 22 || mail[0].Ref == mail[1].Ref || mail[0].Ref == first.Ref || mail[1].Ref == second.Ref {
		t.Fatal("invalid handles")
	}
	for i, answer := range []string{"No", "Yes"} {
		post := Post{To: a.ID(), Request: p.RandomID(), Text: answer, Work: &p.Work{V: 1, Kind: "notice"}}
		j, err := b.Reply(post, mail[1-i].Ref)
		check(t, err)
		if j.Expires != first.Expires {
			t.Fatal("reply outlives request")
		}
		again, err := b.Reply(post, mail[1-i].Ref)
		check(t, err)
		if again.ID != j.ID {
			t.Fatal("retry duplicated reply")
		}
		_, err = b.Reply(post, mail[i].Ref)
		want(t, err, p.ErrConflict)
		b.retry(t, j.ID, "saved")
	}
	answers, err := a.ReceiveActive(0, 2)
	check(t, err)
	if len(answers) != 2 || answers[0].Ref != second.Ref || answers[1].Ref != first.Ref ||
		answers[0].Text != "No" || answers[1].Text != "Yes" {
		t.Fatal("out of order replies matched by position")
	}
	j, err := a.Progress(first.ID)
	check(t, err)
	if j.State == "saved" || j.Receipt != nil {
		t.Fatal("reply substituted for receipt")
	}
	a.retry(t, first.ID, "saved")
	if b.status(t).Inbox != 2 || b.status(t).Memories != 0 || a.status(t).Memories != 0 {
		t.Fatal("retry duplicated question or wrote to notes")
	}
}

func TestRequestCannotRedirectRepliesOrOutliveGrant(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	c := f.node(t)
	both := Permissions{Send: true, Receive: true}
	b.allow(t, c, both)
	a.allow(t, c, both)
	question := Post{To: b.ID(), Request: p.RandomID(), Text: "four?", TTL: 120, Work: &p.Work{V: 1, Kind: "request"}}
	first, err := a.Send(question)
	check(t, err)
	a.retry(t, first.ID, "saved")
	mail, err := b.ReceiveActive(0, 1)
	check(t, err)
	ref := mail[0].Ref
	reply := Post{To: c.ID(), Request: p.RandomID(), Text: "Yes", Work: &p.Work{V: 1, Kind: "notice"}}
	_, err = b.Reply(reply, ref)
	want(t, err, p.ErrAuth)
	reply.To = a.ID()
	_, err = b.Reply(reply, first.Ref)
	want(t, err, p.ErrAuth)
	_, err = c.Reply(reply, ref)
	want(t, err, p.ErrAuth)
	try := func(sender *endpoint, id string, ttl int64) error {
		t.Helper()
		packet, err := sender.self.Seal(a.card, p.Content{Text: "Yes", Work: reply.Work, ReplyTo: id}, ttl, f.clock())
		check(t, err)
		_, _, err = a.save(packet, "")
		return err
	}
	want(t, try(c, first.ID, 90), p.ErrAuth)
	want(t, try(b, first.ID, 121), p.ErrAuth)
	want(t, try(b, p.RandomID(), 120), p.ErrMissing)
	other := submit(t, a, offer(b, "unrelated"))
	want(t, try(b, other, 90), p.ErrAuth)
	if a.status(t).Inbox != 0 || b.status(t).Pending != 0 {
		t.Fatal("accepted unrelated notice")
	}
	pending, err := b.Reply(reply, ref)
	check(t, err)
	f.now.Add(61)
	reply.Request = p.RandomID()
	_, err = b.Reply(reply, ref)
	want(t, err, p.ErrExpired)
	check(t, b.Consume(first.ID))
	b.retry(t, pending.ID, "blocked")
	_, err = b.Reply(reply, ref)
	want(t, err, p.ErrAuth)
	f.now.Add(60)
	_, err = b.Sweep(100)
	check(t, err)
	check(t, b.db.View(func(tx *s.Tx) error {
		if _, ok, e := s.Get[string](tx, "replies", tx.Blind("reply", ref)); e != nil || ok {
			t.Fatal("orphan handle after expiry")
		}
		return nil
	}))
	question.Request = p.RandomID()
	id := submit(t, a, question)
	a.retry(t, id, "saved")
	fresh, err := b.ReceiveActive(0, 1)
	check(t, err)
	check(t, b.Revoke(a.ID()))
	check(t, b.Trust(a.ID(), Peer{Card: a.card, Allow: both}, true))
	_, err = b.Reply(reply, fresh[0].Ref)
	want(t, err, p.ErrAuth)
}
