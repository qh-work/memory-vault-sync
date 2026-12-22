package vault

import (
	"fmt"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestReplacementSurvivesRankingAndKeepsBothObservationTimes(t *testing.T) {
	f := world()
	march := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	f.now.Store(march.Unix())
	a := f.node(t)
	old := a.note(t, "1 March: Badge 14 opens the storage room.")
	f.now.Store(march.AddDate(0, 0, 8).Unix())
	change := a.note(t, "9 March: Badge 14 was replaced by badge 22.")
	a.restart(t)
	for _, q := range []string{"Which badge opens the storage room?", "storage room"} {
		hits := localHits(t, a, q, 2)
		if len(hits) != 2 || !hits[0].Review || !hits[1].Review || !hits[1].Older ||
			hits[0].Record.ID != change || hits[1].Record.ID != old ||
			hits[0].Record.Created != f.now.Load() || hits[1].Record.Created != march.Unix() {
			t.Fatalf("missing dated comparison for %q", q)
		}
	}
	check(t, a.Forget(change))
	if got := oneHit(t, a, "storage room"); got.Review || got.Older || got.Record.ID != old {
		t.Fatal("replacement hint survived deletion")
	}
}

func TestReplacementIsAdvisoryAndBounded(t *testing.T) {
	f := world()
	a := f.node(t)
	a.note(t, "Pass X7 was replaced with pass X8.")
	a.note(t, "Pass X7 belongs to the west desk.")
	hits := localHits(t, a, "west desk", 2)
	if len(hits) != 2 || !hits[0].Review || !hits[1].Review || hits[0].Older || hits[1].Older {
		t.Fatal("reversed insertion order must not resolve the conflict")
	}
	for i := range 50 {
		a.note(t, fmt.Sprintf("Seat X7 was replaced by seat %d.", i))
	}
	result, err := a.Recall("west desk", 2)
	check(t, err)
	if !result.Partial || len(result.Hits) != 1 {
		t.Fatal("an incomplete cross-check must not authorize a single answer")
	}
}

func TestAdvisoryChangeLookupIsLocalAndBounded(t *testing.T) {
	cases := []struct{ plan, change, old string }{
		{"星桥原定周五发布，请提前两天准备好发布稿。", "星桥发布已经取消，等待新的审批。", "周五"},
		{"星桥原定周五发布", "星桥发布已经取消并且没有后续活动", "原定"},
		{"Winter Fair scheduled for Monday.", "Winter Fair is canceled and will not proceed.", "Monday"},
		{"Winter Fair scheduled for Friday.", "Winter Fair, now cancelled.", "Friday"},
		{"星桥原定周五发布", "星桥发布，已取消。", "周五"},
		{"星桥原定周五发布", "星桥周五发布计划取消", "原定"},
		{"银杉例会定于周三下午两点。", "银杉例会改成周二。", "周三"},
		{"风铃讲座每周二15:30开始。", "风铃讲座暂停。", "周二"},
		{"Alpine tour starts on Sunday at 10:30 AM.", "Alpine tour paused.", "Sunday"},
		{"Mercury排练下周六", "Mercury排练已顺延", "周六"},
		{"Bluebell concert scheduled for Friday, use the west door.", "Bluebell concert was moved to Monday.", "Friday"},
		{"Fennel dinner is on Tuesday.", "Fennel dinner called off.", "Tuesday"},
	}
	f := world()
	for _, c := range cases {
		a := f.node(t)
		check(t, a.SaveNote(c.plan, Labels{}, ""))
		first := oneHit(t, a, c.old)
		check(t, a.SaveNote(c.change, Labels{}, ""))
		for i := range 20 {
			check(t, a.SaveNote(fmt.Sprintf("Unrelated festival number%d postponed", i), Labels{}, ""))
		}
		a.restart(t)
		hits := localHits(t, a, c.old, 2)
		if len(hits) != 2 || !hits[0].Review || hits[0].Older || hits[0].Record.Text != c.change ||
			!hits[1].Review || !hits[1].Older || hits[1].Record.Text != c.plan {
			t.Fatalf("old wording %q missed change", c.old)
		}
		if single, err := a.Recall(c.old, 1); err != nil || len(single.Hits) != 1 ||
			!single.Hits[0].Review || !single.Partial || single.Hits[0].Record.Text != c.change {
			t.Fatalf("old wording %q gave wrong one-hit result", c.old)
		}
		untouched, err := a.Inspect(first.Record.ID)
		check(t, err)
		if untouched.State != "current" || untouched.Older || untouched.Review || untouched.ReplacedBy != "" {
			t.Fatal("an advisory hint mutated the signed evidence or graph")
		}
		check(t, a.Forget(hits[0].Record.ID))
		a.restart(t)
		if old := oneHit(t, a, c.old); old.Review || old.Older {
			t.Fatal("stale change posting after forget")
		}
	}
	if f.calls.Load() != 0 {
		t.Fatal("network used for local hints")
	}
}

func TestChangeHintsRejectAmbiguityAndSeparateFacts(t *testing.T) {
	a := world().node(t)
	for _, text := range []string{
		"竹林试飞原定周三", "Atlas launch scheduled for Friday", "Booth reservation Tuesday",
		"Atlas launch venue Thursday", "Rehearsal Sunday",
		"竹林试飞已经取消了吗", "竹林试飞没有取消", "竹林试飞尚未取消", "竹林试飞已取消。这是假消息。",
		"竹林试飞，别的活动已取消", "松林试飞取消", "竹林试飞场地已取消",
		"Atlas launch was not canceled.", "Atlas launch might be postponed.",
		"Atlas launch was cancelled?", "Atlas launch hasn’t been cancelled",
		"Atlas launch, separate lunch cancelled", "Atlas launcher was delayed.",
		"Booth reservation denied", "Rehearsal cancelled",
	} {
		check(t, a.SaveNote(text, Labels{}, ""))
	}
	// Same words, different record kinds. A change of intent never
	// constitutes an observation of the current state of the world.
	_, err := a.Remember(Note{Kind: "goal", Text: "Booth reservation canceled", Request: p.RandomID()})
	check(t, err)
	for _, q := range []string{"周三", "Friday", "Tuesday", "Sunday"} {
		if hit := oneHit(t, a, q); hit.Older || hit.Review {
			t.Fatalf("false change for %q", q)
		}
	}
	check(t, a.SaveNote("Atlas launch was cancelled.", Labels{}, ""))
	if hit := oneHit(t, a, "Thursday"); hit.Older || hit.Review {
		t.Fatal("a launch date change incorrectly rewrote the venue")
	}
}

func TestNewestHintAndExplicitEvidenceHavePrecedence(t *testing.T) {
	a := world().node(t)
	first := a.note(t, "Amber meeting Monday")
	a.note(t, "Amber meeting cancelled and will not proceed")
	newest := a.note(t, "Amber meeting reinstated")
	hits := localHits(t, a, "Monday", 2)
	if len(hits) != 2 || hits[0].Record.ID != newest || !hits[1].Older {
		t.Fatal("stale cancellation won over later reinstatement")
	}
	if restored := localHits(t, a, "proceed", 2); len(restored) != 2 || restored[0].Record.ID != newest || !restored[1].Older {
		t.Fatal("a later negation prevented restoration")
	}
	_, err := a.Remember(Note{Kind: "fact", Request: p.RandomID(), Text: "check status with the organizer",
		Links: Links{Conflicts: []string{newest}}})
	check(t, err)
	if oneHit(t, a, "Monday").Record.ID != first {
		t.Fatal("promoted a disputed marker or looked past it")
	}
	fixed, err := a.Remember(Note{Kind: "fact", Request: p.RandomID(), Text: "Amber meeting Tuesday",
		Links: Links{Supersedes: []string{first}}})
	check(t, err)
	a.note(t, "Amber meeting moved to Thursday")
	if hit := oneHit(t, a, "Monday"); hit.Record.ID != fixed || hit.Review {
		t.Fatal("a heuristic overrode an explicit correction")
	}
}

func TestChangesNeverCompareTopicsOrImportedNotes(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	pair(t, a, b)
	for _, item := range []struct {
		old, change, day string
		remoteChange     bool
	}{
		{"Elm launch scheduled Friday", "Elm launch called off", "Friday", true},
		{"Cedar concert is on Monday", "Cedar concert cancelled", "Monday", false},
	} {
		remote, local := item.old, item.change
		if item.remoteChange {
			remote, local = local, remote
		}
		id := a.note(t, remote)
		b.note(t, local)
		msg := a.send(t, b, id)
		a.retry(t, msg.ID, "saved")
		check(t, b.Accept(msg.ID, []string{id}))
		if hit := oneHit(t, b, item.day); hit.Local != item.remoteChange || hit.Older || hit.Review {
			t.Fatal("cross-author review")
		}
	}
	check(t, b.SaveNote("Cypress picnic Saturday", Labels{Topic: "cypress"}, ""))
	check(t, b.SaveNote("Cypress picnic postponed", Labels{}, ""))
	if hit := oneHit(t, b, "Saturday"); hit.Topic != "cypress" || hit.Review {
		t.Fatal("linked an unlabelled update to a topic")
	}
}

func TestNeedsReviewOnlyForAffirmativeChanges(t *testing.T) {
	for _, text := range []string{
		"Winter Fair is canceled and will not proceed.", "Winter Fair cancelled due to incorrect booking.",
		"星桥发布已经取消并且没有后续活动", "星桥发布已取消，不要再排期。", "未来展览推迟到周四。", "通知已撤回。",
		"音乐会延期。", "暂停办理。", "准许已经撤销。", "活动不再举行。",
		"Ferry CANCELED.", "Picnic cancelled", "Late service called off",
		"Amber project paused. Do not act.", "Consent withdrawn.", "Task postponed.",
	} {
		if !NeedsReview(text) {
			t.Errorf("missed affirmative change %q", text)
		}
	}
	for _, text := range []string{
		"星桥发布没有取消并且会按时开始", "星桥发布取消没有", "星桥发布取消并且没有后续活动吗？",
		"Winter Fair is not canceled and will proceed.", "Winter Fair canceled if it snows.",
		"Winter Fair canceled or not", "Winter Fair canceled and will not proceed?",
		"Winter Fair canceled. That was false.", "Winter Fair was canceled is an incorrect claim.",
		"周五见", "周会是否取消", "周会取消了吗", "聚会可能取消。", "不要取消周五课程。",
		"我们计划取消下周排练", "星桥发布计划取消了吗？", "申请撤回审批", "已经确认不延期。", "活动还没被取消。", "活动暂不推迟。",
		"如果下雨，活动取消。", "展览尚未取消。", "场馆已暂停开放的消息不属实。",
		"Was the service canceled?", "Ferry not delayed", "Launch wasn't cancelled.",
		"The concert hasn’t been postponed.", "The hike may be called off.",
		"If it rains, lunch canceled.", "Lunch no longer cancelled.", "Reinstated.",
		"A cancellation policy", "Bluebell concert is still on.",
	} {
		if NeedsReview(text) {
			t.Errorf("false change warning for %q", text)
		}
	}
}
