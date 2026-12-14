package vault

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func answerRequest(t *testing.T, a, b *endpoint) (Progress, AnswerArgs) {
	t.Helper()
	text := strings.Repeat("核对", 70) + "  dispatch total?\n"
	req, err := a.Send(Post{Request: p.RandomID(), To: b.ID(), Text: text,
		TTL: 600, Work: &p.Work{V: 1, Kind: "request", Memory: "review"}})
	check(t, err)
	a.retry(t, req.ID, "saved")
	mail, err := b.Receive(0, 1)
	check(t, err)
	if len(mail) != 1 || mail[0].Expires != req.Expires {
		t.Fatal("missing signed request deadline")
	}
	return req, AnswerArgs{Request: p.RandomID(), To: mail[0].From, ReplyTo: mail[0].ID, Question: mail[0].Text,
		Rule: "dispatch/v1", Statement: "38", AsOf: a.f.now.Load(), Expires: mail[0].Expires}
}

func TestSignedAnswerPersistsOnceAcrossLostReceipt(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	req, args := answerRequest(t, a, b)
	f.now.Add(5)
	before := f.calls.Load()
	var wg sync.WaitGroup
	results := make([]Progress, 4)
	for i := range results {
		wg.Go(func() {
			result, err := b.Answer(args)
			if err != nil {
				t.Error(err)
			}
			results[i] = result
		})
	}
	wg.Wait()
	first := results[0]
	for _, job := range results {
		if job.ID != first.ID || job.State != "queued" || job.Expires != req.Expires || job.Ref != "" {
			t.Fatal("concurrent calls did not resolve to one queued packet")
		}
	}
	if b.status(t).Pending != 1 || f.calls.Load() != before {
		t.Fatal("creation transmitted mail or created duplicate jobs")
	}
	for _, change := range []func(*AnswerArgs){
		func(x *AnswerArgs) { x.To = p.RandomID() },
		func(x *AnswerArgs) { x.ReplyTo = p.RandomID() },
		func(x *AnswerArgs) { x.Question += " " },
		func(x *AnswerArgs) { x.Rule += "b" },
		func(x *AnswerArgs) { x.Statement += " units" },
		func(x *AnswerArgs) { x.AsOf++ },
		func(x *AnswerArgs) { x.Expires-- },
	} {
		other := args
		change(&other)
		_, err := b.Answer(other)
		want(t, err, p.ErrConflict)
	}
	_, err := b.Send(Post{Request: args.Request, To: a.ID(), Text: "38"})
	want(t, err, p.ErrConflict)
	var original []byte
	b.network = transportFunc(func(ctx context.Context, dest p.Card, r p.Request) (p.Response, error) {
		var err error
		original, err = p.Encode(r.Packet)
		check(t, err)
		reply, err := b.call(ctx, dest, r)
		check(t, err)
		if reply.Receipt == nil {
			t.Fatal("no receipt to drop")
		}
		return p.Response{}, p.ErrOffline
	})
	b.retry(t, first.ID, "queued")
	a.restart(t)
	b.restart(t)
	f.now.Store(req.Expires - 1)
	again, err := b.Answer(args)
	check(t, err)
	if again.ID != first.ID || again.Attempts != 1 {
		t.Fatal("late replay replaced the signed job")
	}
	b.network = transportFunc(func(ctx context.Context, dest p.Card, r p.Request) (p.Response, error) {
		raw, err := p.Encode(r.Packet)
		check(t, err)
		if !bytes.Equal(raw, original) {
			t.Fatal("retry changed signed ciphertext")
		}
		return b.call(ctx, dest, r)
	})
	b.retry(t, first.ID, "saved")
	items, err := a.ReceiveActive(0, 2)
	check(t, err)
	if len(items) != 1 || items[0].ID != first.ID || items[0].Ref != req.Ref ||
		items[0].ReplyTo != req.ID || items[0].Text != "" || len(items[0].Records) != 0 ||
		items[0].Work == nil || *items[0].Work != (p.Work{V: 1, Kind: "notice"}) ||
		items[0].Answer == nil || items[0].Answer.Statement != args.Statement {
		t.Fatal("unexpected signed reply content")
	}
	check(t, items[0].Answer.Verify(b.ID(), a.ID(), req.ID, args.Question, args.Rule, 600, f.now.Load()))
	if a.status(t).Memories != 0 || b.status(t).Memories != 0 || b.status(t).Pending != 0 {
		t.Fatal("answer affected memory or left pending work")
	}
	f.now.Add(1)
	items, err = a.ReceiveActive(0, 2)
	check(t, err)
	if len(items) != 1 || items[0].ID != "" || items[0].Answer != nil {
		t.Fatal("expired answer still visible in active mail")
	}
	again, err = b.Answer(args)
	check(t, err)
	if again.ID != first.ID || again.State != "saved" || again.Receipt == nil {
		t.Fatal("expired replay did not return the original outcome")
	}
}

func TestSignedAnswerRequiresExactQuestionAndDeadline(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	c := f.node(t)
	b.allow(t, c, Permissions{Send: true, Receive: true})
	req, args := answerRequest(t, a, b)
	plain := a.send(t, b)
	a.retry(t, plain.ID, "saved")
	for _, tc := range []struct {
		name   string
		change func(*AnswerArgs)
		reason error
	}{
		{"redirect", func(x *AnswerArgs) { x.To = c.ID() }, p.ErrAuth},
		{"malformed", func(x *AnswerArgs) { x.ReplyTo = req.Ref }, p.ErrInvalid},
		{"unknown", func(x *AnswerArgs) { x.ReplyTo = p.RandomID() }, p.ErrMissing},
		{"plain", func(x *AnswerArgs) { x.ReplyTo = plain.ID }, p.ErrAuth},
		{"preview", func(x *AnswerArgs) { x.Question = string([]rune(x.Question)[:128]) }, p.ErrConflict},
		{"trimmed", func(x *AnswerArgs) { x.Question = strings.TrimSpace(x.Question) }, p.ErrConflict},
		{"deadline", func(x *AnswerArgs) { x.Expires++ }, p.ErrInvalid},
		{"short", func(x *AnswerArgs) { x.Expires = x.AsOf + 59 }, p.ErrExpired},
		{"future", func(x *AnswerArgs) { x.AsOf++ }, p.ErrExpired},
		{"too_old", func(x *AnswerArgs) { x.AsOf = x.Expires - 86401 }, p.ErrInvalid},
		{"bad_rule", func(x *AnswerArgs) { x.Rule = "two words" }, p.ErrInvalid},
		{"private", func(x *AnswerArgs) { x.Statement = strings.Repeat("a", 64) }, p.ErrPrivate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := args
			tc.change(&bad)
			_, err := b.Answer(bad)
			want(t, err, tc.reason)
		})
	}
	if b.status(t).Pending != 0 {
		t.Fatal("invalid answer left a job")
	}
	// All failures rolled back the same key. Sixty seconds is inclusive.
	args.Expires = args.AsOf + 60
	queued, err := b.Answer(args)
	check(t, err)
	if queued.Expires != args.Expires {
		t.Fatal("changed host deadline")
	}
	f.now.Add(60)
	calls := f.calls.Load()
	b.retry(t, queued.ID, "expired_unconfirmed")
	if f.calls.Load() != calls {
		t.Fatal("sent expired answer")
	}
	f.now.Store(req.Expires)
	args.Request = p.RandomID()
	args.Expires = req.Expires + 600
	_, err = b.Answer(args)
	want(t, err, p.ErrExpired)
	_, err = b.Sweep(32)
	check(t, err)
	_, err = b.Answer(args)
	want(t, err, p.ErrExpired)
	// Arbitrary host send inputs cannot supply an answer.
	want(t, p.Decode([]byte(`{"answer":{}}`), &Post{}), p.ErrInvalid)
}

func TestSignedAnswerWaitsForClockRecovery(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	_, args := answerRequest(t, a, b)
	f.now.Add(-1)
	early := args
	early.AsOf = f.now.Load()
	_, err := b.Answer(early)
	want(t, err, p.ErrExpired)
	args.AsOf = f.now.Add(20)
	job, err := b.Answer(args)
	check(t, err)
	b.restart(t)
	f.now.Add(-1)
	before := f.calls.Load()
	_, err = b.Retry(t.Context(), job.ID)
	want(t, err, p.ErrExpired)
	if f.calls.Load() != before || b.status(t).Pending != 1 {
		t.Fatal("clock rollback transmitted or discarded the job")
	}
	f.now.Add(1)
	b.retry(t, job.ID, "saved")
}

func TestSignedAnswerCannotSurviveRequestInvalidation(t *testing.T) {
	for _, operation := range []string{"consume", "remove_send", "revoke_restore", "restore_backup"} {
		t.Run(operation, func(t *testing.T) {
			f := world()
			a, b := workPeers(t, f)
			req, args := answerRequest(t, a, b)
			queued, err := b.Answer(args)
			check(t, err)
			switch operation {
			case "consume":
				check(t, b.Consume(req.ID))
			case "remove_send":
				b.allow(t, a, Permissions{Receive: true})
			case "revoke_restore":
				check(t, b.Revoke(a.ID()))
				check(t, b.Trust(a.ID(), Peer{Card: a.card, Allow: Permissions{Receive: true, Send: true}}, true))
			case "restore_backup":
				backup := filepath.Join(t.TempDir(), "snap", "backup")
				check(t, b.db.Backup(backup))
				check(t, b.db.Close())
				b.path = filepath.Join(t.TempDir(), "restored", "vault.db")
				_, err = s.Restore(b.path, backup, b.key)
				check(t, err)
				b.open(t, false)
			}
			args.Request = p.RandomID()
			_, err = b.Answer(args)
			want(t, err, p.ErrAuth)
			calls := f.calls.Load()
			b.retry(t, queued.ID, "blocked")
			if f.calls.Load() != calls || b.status(t).Pending != 0 {
				t.Fatal("invalidated job transmitted or remained queued")
			}
		})
	}
}

func TestSignedAnswerChecksLocalRequestDigestAndLegacyJobs(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	req, args := answerRequest(t, a, b)
	deliver := func(question string) error {
		t.Helper()
		claim := args.claim(b.ID())
		claim.QuestionSHA256 = p.Digest([]byte(question))
		answer, err := b.self.SignAnswer(claim, f.now.Load())
		check(t, err)
		packet, err := b.self.Seal(a.card, p.Content{ReplyTo: req.ID, Work: &p.Work{V: 1, Kind: "notice"}, Answer: answer}, 600, f.clock())
		check(t, err)
		_, _, err = a.save(packet, "")
		return err
	}
	// A legitimate sender can still sign a statement about another question.
	want(t, deliver(args.Question+"?"), p.ErrAuth)
	check(t, a.db.Update(func(tx *s.Tx) error {
		j, err := loadJob(tx, req.ID)
		if err != nil {
			return err
		}
		if j.Guard.QuestionSHA256 != p.Digest([]byte(args.Question)) {
			t.Fatal("missing question digest")
		}
		j.Guard.QuestionSHA256 = ""
		raw, err := p.Encode(j)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, []byte("QuestionSHA256")) || bytes.Contains(raw, []byte("AnswerAsOf")) {
			t.Fatal("optional answer fields were not omitted for a legacy job")
		}
		return s.Put(tx, "outbox", tx.Blind("outbox", j.ID), j)
	}))
	a.restart(t)
	want(t, deliver(args.Question), p.ErrAuth)
	if a.status(t).Inbox != 0 {
		t.Fatal("admitted unverifiable answer")
	}
	plain := Post{Request: p.RandomID(), To: a.ID(), Text: "38", ReplyTo: req.ID, Work: &p.Work{V: 1, Kind: "notice"}}
	b.retry(t, submit(t, b, plain), "saved")
	items, err := a.ReceiveActive(0, 2)
	check(t, err)
	if len(items) != 1 || items[0].Text != "38" || items[0].Answer != nil || items[0].Ref != req.Ref {
		t.Fatal("legacy plain notice stopped working")
	}
}

func TestSignedAnswerUsesPinnedRelayAndChatCursor(t *testing.T) {
	a, b, c, relay := sharedChatMailbox(t)
	ask := Post{Request: p.RandomID(), To: b.ID(), Text: "Count?", TTL: 600, Work: &p.Work{V: 1, Kind: "request"}}
	req, err := a.Send(ask)
	check(t, err)
	a.retry(t, req.ID, "stored")
	check(t, b.SyncChat(t.Context(), a.ID(), false, true))
	a.retry(t, req.ID, "saved")
	args := AnswerArgs{Request: p.RandomID(), To: a.ID(), ReplyTo: req.ID, Question: ask.Text, Rule: "count/v1", Statement: "38", AsOf: a.f.now.Load(), Expires: req.Expires}
	j, err := b.Answer(args)
	check(t, err)
	stored := b.retry(t, j.ID, "stored")
	if len(stored.Copies) != 1 || stored.Copies[0] != relay.ID() || stored.Receipt != nil {
		t.Fatal("relay confused with a signed receipt")
	}
	check(t, a.SyncChat(t.Context(), c.ID(), false, true))
	if a.status(t).Inbox != 0 {
		t.Fatal("answer crossed chat boundary")
	}
	check(t, a.SyncChat(t.Context(), b.ID(), false, true))
	b.retry(t, j.ID, "saved")
	items, err := a.ReceiveActiveFrom(b.ID(), 0, 1)
	check(t, err)
	if len(items) != 1 || items[0].Ref != req.Ref || items[0].Answer == nil {
		t.Fatal("lost relay answer or local request reference")
	}
	check(t, items[0].Answer.Verify(b.ID(), a.ID(), req.ID, ask.Text, args.Rule, 60, a.f.now.Load()))
}

func TestRequestDeadlineOnlyInNewOperatorHistory(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	req, args := answerRequest(t, a, b)
	a.retry(t, a.send(t, b).ID, "saved")
	notice := Post{Request: p.RandomID(), To: b.ID(), Text: "Notice", Work: &p.Work{V: 1, Kind: "notice"}}
	a.retry(t, submit(t, a, notice), "saved")
	b.restart(t)
	mail, err := b.Receive(0, 3)
	check(t, err)
	raw, err := p.Encode(mail)
	check(t, err)
	if len(mail) != 3 || mail[0].Expires != req.Expires || bytes.Count(raw, []byte(`"expires":`)) != 1 {
		t.Fatal("deadline lost after restart or added to unrelated mail")
	}
	active, err := b.ReceiveActive(0, 1)
	check(t, err)
	if len(active) != 1 || active[0].ID != req.ID || active[0].Expires != 0 {
		t.Fatal("deadline reached a restricted inbox")
	}
	setDeadline := func(expires int64) {
		t.Helper()
		row := mail[0]
		row.Expires = expires
		check(t, b.db.Update(func(tx *s.Tx) error {
			return s.Put(tx, "inbox", s.Number(row.Seq), row)
		}))
	}
	setDeadline(req.Expires + 1)
	_, err = b.Answer(args)
	want(t, err, p.ErrCorrupt)
	// Recreate an older inbox row without the optional field. A live seen
	// record must not cause a guessed or backfilled delivery deadline.
	setDeadline(0)
	b.restart(t)
	mail, err = b.Receive(0, 1)
	check(t, err)
	raw, err = p.Encode(mail)
	check(t, err)
	if len(mail) != 1 || mail[0].ID != req.ID || mail[0].Expires != 0 || bytes.Contains(raw, []byte(`"expires":`)) {
		t.Fatal("legacy request changed")
	}
	_, err = b.Answer(args)
	want(t, err, p.ErrAuth)
	notice.To, notice.ReplyTo = a.ID(), req.ID
	b.retry(t, submit(t, b, notice), "saved")
}
