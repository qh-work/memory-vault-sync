package vault

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func localHits(t testing.TB, e *endpoint, query string, limit int) []Evidence {
	t.Helper()
	got, err := e.Recall(query, limit)
	check(t, err)
	if got.NetworkAccessed || got.Postings > 32*96 {
		t.Fatal("lookup exceeded local budget")
	}
	return got.Hits
}

func oneHit(t testing.TB, e *endpoint, query string) Evidence {
	t.Helper()
	got := localHits(t, e, query, 2)
	if len(got) != 1 {
		t.Fatalf("%q: expected one current record, got %d", query, len(got))
	}
	return got[0]
}

func TestTopicHistoryRestartAndForget(t *testing.T) {
	f := world()
	a := f.node(t)
	first := Labels{Topic: "Ａｔｌａｓ　dispatch", Aka: "invoice"}
	check(t, a.SaveNote("Open the saffron crate", first, "initial-claim"))
	root := oneHit(t, a, "invoice")
	a.restart(t)
	next := Labels{Topic: "atlas  DISPATCH"}
	for i := range 24 {
		check(t, a.SaveNote(fmt.Sprintf("revision%d", i), next, ""))
	}
	check(t, a.SaveNote("do not proceed", next, "final-claim"))
	a.restart(t)
	check(t, a.SaveNote("do not proceed", next, "final-claim"))
	check(t, a.SaveNote("do not proceed", next, ""))
	want(t, a.SaveNote("Open the saffron crate", first, "initial-claim"), p.ErrConflict)
	want(t, a.SaveNote("different claim", next, "final-claim"), p.ErrConflict)
	if a.status(t).Memories != 26 {
		t.Fatal("duplicate topic records")
	}
	initial, err := a.Inspect(root.Record.ID)
	check(t, err)
	if initial.State != "superseded" || initial.Record.Text != root.Record.Text {
		t.Fatal("rewrote historical evidence")
	}
	head := oneHit(t, a, "atlas dispatch")
	for _, q := range []string{"saffron", "invoice", "收据", "ATLAS　dispatch", "revision5"} {
		r := oneHit(t, a, q)
		if r.Record.ID != head.Record.ID || r.Record.Text != "do not proceed" || r.Topic != next.Topic ||
			r.State != "current" || r.Review || r.Older {
			t.Fatalf("%q did not resolve to the latest topic evidence", q)
		}
	}
	check(t, a.Forget(head.Record.ID))
	a.restart(t)
	want(t, a.SaveNote("do not proceed", next, "final-claim"), p.ErrMissing)
	if len(localHits(t, a, "atlas dispatch", 2)) != 0 {
		t.Fatal("forgotten topic revived older evidence")
	}
	if gone, alias, err := a.ReadTopic(first.Topic); err != nil || gone.Topic != "" || alias != "" {
		t.Fatal("forgotten topic remained editable", err)
	}
	check(t, a.SaveNote("unrelated new series", next, ""))
	if oneHit(t, a, "atlas dispatch").Record.Text != "unrelated new series" ||
		len(localHits(t, a, "saffron", 2)) != 0 {
		t.Fatal("old and new topic series crossed")
	}
	if f.calls.Load() != 0 {
		t.Fatal("unexpected network call")
	}
}

func TestTopicAgainstConflictsAndOperatorLinks(t *testing.T) {
	a := world().node(t)
	l := Labels{Topic: "aurora"}
	check(t, a.SaveNote("check-in is on Tuesday", l, ""))
	first := oneHit(t, a, "aurora")
	competing, err := a.Remember(Note{Kind: "decision", Text: "check-in Wednesday", Request: p.RandomID(),
		Links: Links{Conflicts: []string{first.Record.ID}}})
	check(t, err)
	want(t, a.SaveNote("check-in Friday", l, ""), p.ErrConflict)
	if oneHit(t, a, l.Topic).State != "conflicted" {
		t.Fatal("hidden conflict")
	}
	if hit, _, err := a.ReadTopic(l.Topic); err != nil || hit.State != "conflicted" || hit.Revision() != "" {
		t.Fatal("conflicted topic remained editable", err)
	}
	check(t, a.Forget(competing))
	check(t, a.SaveNote("check-in Friday", l, ""))
	head := oneHit(t, a, l.Topic)
	official, err := a.Remember(Note{Kind: "correction", Text: "confirmed for next month", Request: p.RandomID(),
		Links: Links{Supersedes: []string{head.Record.ID}}})
	check(t, err)
	a.restart(t)
	want(t, a.SaveNote("check-in Saturday", l, ""), p.ErrConflict)
	if _, _, err := a.ReadTopic(l.Topic); err != p.ErrConflict {
		t.Fatal("edit bypassed an operator decision", err)
	}
	for _, query := range []string{l.Topic, "Tuesday", "Friday"} {
		if oneHit(t, a, query).Record.ID != official {
			t.Fatal("operator decision did not win")
		}
	}
	check(t, a.Forget(official))
	if len(localHits(t, a, l.Topic, 2)) != 0 {
		t.Fatal("operator correction removal revived evidence")
	}
}

func TestExactTopicWinsEvenWhenWordsAreHot(t *testing.T) {
	a := world().node(t)
	l := Labels{Topic: "morning briefing"}
	check(t, a.SaveNote("the designated item", l, ""))
	for i := range 100 {
		a.note(t, fmt.Sprintf("morning briefing sample%d", i))
	}
	result, err := a.Recall("morning briefing", 1)
	check(t, err)
	if len(result.Hits) != 1 || result.Hits[0].Topic != l.Topic || !result.Partial {
		t.Fatal("exact topic displaced by high-frequency postings")
	}
}

func TestReadTopicBeyondKeywordBudget(t *testing.T) {
	a := world().node(t)
	label := Labels{Topic: "Atlas  dispatch", Aka: "desk"}
	for i := range 100 {
		check(t, a.SaveNote(fmt.Sprintf("Revision %d", i), label, ""))
	}
	ordinary, err := a.Recall("Atlas dispatch", 2)
	check(t, err)
	if !ordinary.Partial {
		t.Fatal("lost the ordinary search bound")
	}
	a.restart(t)
	hit, alias, err := a.ReadTopic("Ａｔｌａｓ DISPATCH")
	check(t, err)
	if hit.Topic != label.Topic || alias != label.Aka || hit.Record.Text != "Revision 99" || hit.Revision() == "" {
		t.Fatal("failed exact local lookup")
	}
	_, err = a.SaveRevision("Published", label, hit.Revision())
	check(t, err)
	_, err = a.SaveRevision("Stale", label, hit.Revision())
	want(t, err, p.ErrConflict)
}

func TestLocalLabelsAndAliasesNeverTravel(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	pair(t, a, b)
	private := Labels{Topic: "amberporcupine", Aka: "bluechinchilla"}
	check(t, a.SaveNote("limited synthetic example", private, ""))
	first := oneHit(t, a, private.Aka)
	if len(first.Record.Tags) != 0 {
		t.Fatal("local labels copied to signed record")
	}
	shared := a.send(t, b, first.Record.ID)
	a.retry(t, shared.ID, "saved")
	inbox, err := b.Receive(0, 1)
	check(t, err)
	wire, err := p.Encode(inbox)
	check(t, err)
	check(t, a.db.Close())
	disk, err := os.ReadFile(a.path)
	a.open(t, false)
	check(t, err)
	check(t, b.Accept(shared.ID, []string{first.Record.ID}))
	check(t, a.Forget(first.Record.ID))
	for _, x := range []string{private.Topic, private.Aka} {
		if bytes.Contains(wire, []byte(x)) || bytes.Contains(disk, []byte(x)) {
			t.Fatal("leaked unencrypted local label")
		}
		for _, peer := range []*endpoint{a, b} {
			got, err := peer.Recall(x, 1)
			check(t, err)
			if len(got.Hits) != 0 || got.Postings != 0 {
				t.Fatal("leaked or stale local index")
			}
		}
	}
	if imported := oneHit(t, b, "limited"); imported.Local || imported.Topic != "" {
		t.Fatal("incorrect author or label after import")
	}
}

func TestCompactLabelValidationAndConcurrentRetries(t *testing.T) {
	a := world().node(t)
	for _, l := range []Labels{
		{Topic: strings.Repeat("a", 65)}, {Aka: strings.Repeat("文", 43)}, {Topic: "   "},
		{Aka: "!"}, {Topic: "tab\there"}, {Aka: "e\u202ev"}, {Topic: "hi\"there"}, {Aka: "x\\y"},
	} {
		want(t, a.SaveNote("example", l, ""), p.ErrInvalid)
	}
	for _, l := range []Labels{{Topic: "password:abcdef"}, {Aka: "ＰＡＳＳＷＯＲＤ：abcdef"}} {
		want(t, a.SaveNote("example", l, ""), p.ErrPrivate)
	}
	if a.status(t).Memories != 0 {
		t.Fatal("invalid write committed")
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			for _, l := range []Labels{{Topic: "one"}, {Aka: "two"}, {}} {
				if err := a.SaveNote("three exact copies", l, ""); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if a.status(t).Memories != 3 {
		t.Fatal("duplicate compact writes")
	}
}
