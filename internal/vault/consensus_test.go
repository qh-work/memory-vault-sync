package vault

import (
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestConsensusRequiresPinnedIndependentRespondents(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	c := f.node(t)
	both := Permissions{Receive: true, Send: true}
	a.allow(t, c, both)
	c.allow(t, a, both)
	text := "第 17 轮，周五查看两件样品。"
	one := Member{b.ID(), deliverOffer(t, a, b, text)}
	two := Member{c.ID(), deliverOffer(t, a, c, text)}
	r := Round{p.Digest([]byte(text)), []Member{one, two}}
	observe := func(state string, count int) {
		t.Helper()
		view, err := a.Consensus(r)
		check(t, err)
		if view.State != state || view.Agreed != count || view.Total != 2 || view.Executable ||
			view.Terms != r.Terms || view.Expires != f.clock().Unix()+86400 {
			t.Fatalf("unexpected tally %+v", view)
		}
	}
	observe("pending", 0)
	b.retry(t, submit(t, b, vote(a, one.Proposal, "agree", text)), "saved")
	observe("pending", 1)
	c.retry(t, submit(t, c, vote(a, two.Proposal, "agree", text)), "saved")
	observe("unanimous", 2)
	// A new proposal with the same text is independent. The roster remains
	// a trusted input even when the host runs several rounds in parallel.
	other := Member{b.ID(), deliverOffer(t, a, b, text)}
	v, err := a.Consensus(Round{r.Terms, []Member{other, two}})
	check(t, err)
	if v.State != "pending" || v.Agreed != 1 {
		t.Fatal("reused an earlier vote")
	}
	revision := Member{b.ID(), deliverOffer(t, a, b, text+" "+"周六也可。")}
	reversed := Member{b.ID(), deliverOffer(t, b, a, text)}
	for _, tc := range []struct {
		r   Round
		err error
	}{
		{Round{r.Terms, []Member{one}}, p.ErrInvalid},
		{Round{r.Terms, []Member{one, other}}, p.ErrInvalid},
		{Round{r.Terms, []Member{one, {two.Peer, one.Proposal}}}, p.ErrInvalid},
		{Round{r.Terms, []Member{{a.ID(), one.Proposal}, two}}, p.ErrInvalid},
		{Round{r.Terms, []Member{{two.Peer, one.Proposal}, {one.Peer, two.Proposal}}}, p.ErrAuth},
		{Round{r.Terms, []Member{reversed, two}}, p.ErrAuth},
		{Round{r.Terms, make([]Member, MaxRespondents+1)}, p.ErrInvalid},
		{Round{p.RandomID(), r.Members}, p.ErrConflict},
		{Round{r.Terms, []Member{revision, two}}, p.ErrConflict},
		{Round{r.Terms, []Member{one, {c.ID(), p.RandomID()}}}, p.ErrMissing},
	} {
		got, err := a.Consensus(tc.r)
		want(t, err, tc.err)
		if got != (Tally{}) {
			t.Fatal("partial result for an invalid roster")
		}
	}
	check(t, b.Withdraw(one.Proposal))
	observe("unanimous", 2) // a has not heard yet
	b.retry(t, submit(t, b, vote(a, one.Proposal, "withdraw", "")), "saved")
	observe("not_agreed", 1)
	a.restart(t)
	observe("not_agreed", 1)
	check(t, a.Revoke(c.ID()))
	_, err = a.Consensus(r)
	want(t, err, p.ErrAuth)
	for _, node := range []*endpoint{a, b, c} {
		if node.status(t).Memories != 0 {
			t.Fatal("a tally created a memory")
		}
	}
}

func TestVetoOvertakesProposalAndSurvivesRestart(t *testing.T) {
	f := world()
	a, b := workPeers(t, f)
	c := f.node(t)
	b.allow(t, c, Permissions{Send: true, Receive: true})
	seal := func(sender *endpoint, kind, text, ref string, ttl int64) p.Packet {
		t.Helper()
		packet, err := sender.self.Seal(b.card, p.Content{Text: text, ReplyTo: ref, Work: &p.Work{V: 1, Kind: kind}}, ttl, f.clock())
		check(t, err)
		return packet
	}
	admit := func(packet p.Packet) {
		t.Helper()
		receipt, fresh, err := b.save(packet, "")
		check(t, err)
		if !fresh || receipt.ID != packet.ID() {
			t.Fatal("wrong receipt")
		}
	}
	late := seal(a, "proposal", "old terms", "", 600)
	other := seal(a, "proposal", "new terms", "", 600)
	admit(seal(a, "withdraw", "", late.ID(), 60))
	admit(seal(c, "withdraw", "", other.ID(), 60))
	// The withdrawal message can expire and be consumed before the proposal.
	f.now.Add(61)
	_, err := b.Sweep(64)
	check(t, err)
	b.restart(t)
	admit(late)
	admit(other)
	checkAgreement(t, b, late.ID(), "withdrawn")
	checkAgreement(t, b, other.ID(), "pending")
	_, err = b.Send(vote(a, late.ID(), "agree", "old terms"))
	want(t, err, p.ErrConflict)
	page, err := b.ReceiveActive(2, 2)
	check(t, err)
	if len(page) != 2 || page[1].ID != other.ID() {
		t.Fatal("another sender suppressed the current offer")
	}
	assertWithheld(t, page[0], 3)
	// Unknown withdrawals have their own per-peer budget and cannot fill
	// the proposal table, including when the proposer retries a veto.
	ref := p.RandomID()
	admit(seal(a, "withdraw", "", ref, 60))
	admit(seal(a, "withdraw", "", ref, 60))
	for range 62 {
		admit(seal(a, "withdraw", "", p.RandomID(), 60))
	}
	_, _, err = b.save(seal(a, "withdraw", "", p.RandomID(), 60), "")
	want(t, err, p.ErrCapacity)
	admit(seal(a, "proposal", "still open", "", 600))
	f.now.Add(p.MaxTTL + p.MaxClockSkew + 1)
	_, err = b.Sweep(512)
	check(t, err)
	admit(seal(a, "withdraw", "", p.RandomID(), 60))
}

func TestClosedWorkDoesNotReturnAsCurrentMail(t *testing.T) {
	for _, stop := range []string{"withdraw", "decline"} {
		t.Run(stop, func(t *testing.T) {
			f := world()
			a, b := workPeers(t, f)
			id := deliverOffer(t, a, b, "restricted draft")
			if stop == "withdraw" {
				b.retry(t, submit(t, b, vote(a, id, "agree", "restricted draft")), "saved")
				view, err := a.ReceiveActive(0, 1)
				check(t, err)
				if len(view) != 1 || view[0].Work == nil || view[0].Work.Kind != "agree" {
					t.Fatal("current vote missing")
				}
			}
			b.retry(t, submit(t, b, vote(a, id, stop, "")), "saved")
			old, err := b.ReceiveActive(0, 1)
			check(t, err)
			assertWithheld(t, old[0], 1)
			page, err := a.ReceiveActive(0, 2)
			check(t, err)
			if stop == "withdraw" {
				assertWithheld(t, page[0], 1)
			}
			if last := page[len(page)-1]; last.Work == nil || last.Work.Kind != stop {
				t.Fatal("lost the negative decision")
			}
			raw, err := b.Receive(0, 1)
			check(t, err)
			if len(raw) != 1 || raw[0].ID != id || raw[0].Text != "restricted draft" {
				t.Fatal("administrator lost history")
			}
		})
	}
}
