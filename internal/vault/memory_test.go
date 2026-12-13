package vault

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestRecallAndCorrectionsAreLocal(t *testing.T) {
	f := world()
	a := f.node(t)
	first := a.note(t, "巴黎的备用配色 = AZURE")
	old, _ := a.Inspect(first)
	second, err := a.Remember(Note{Request: "correction-one", Kind: "correction", Text: "里昂改用海绿色", Tags: []string{"Emerald"}, Links: Links{Supersedes: []string{first}}})
	check(t, err)
	a.restart(t)
	stale, err := a.Inspect(first)
	check(t, err)
	if stale.State != "superseded" || stale.ReplacedBy != second || !bytes.Equal(stale.Record.Signature, old.Record.Signature) {
		t.Fatal("changed immutable record or broken update")
	}
	for _, query := range []string{"巴黎", "azure", "海绿色", "里", "ＥＭＥＲＡＬＤ", "Emerald"} {
		result, err := a.Recall(query, 4)
		check(t, err)
		if result.NetworkAccessed || len(result.Hits) != 1 || result.Hits[0].Record.ID != second {
			t.Fatalf("incorrect recall for %q", query)
		}
	}
	competing, err := a.Remember(Note{Request: "different-conclusion", Kind: "fact", Text: "里昂可能改用紫色", Links: Links{Conflicts: []string{second}}})
	check(t, err)
	both, err := a.Recall("里昂", 8)
	check(t, err)
	if len(both.Hits) != 2 || both.Hits[0].State != "conflicted" || both.Hits[1].State != "conflicted" {
		t.Fatal("hidden conflict")
	}
	resolution, err := a.Remember(Note{Request: "resolve-both", Kind: "decision", Text: "新的决定为亮黄色", Links: Links{Supersedes: []string{second, competing}}})
	check(t, err)
	one, err := a.Recall("里昂", 8)
	check(t, err)
	if len(one.Hits) != 1 || one.Hits[0].Record.ID != resolution || one.Hits[0].State != "current" {
		t.Fatal("unresolved")
	}
	if f.calls.Load() != 0 {
		t.Fatal("unexpected network call")
	}
}
func TestMemoryIdempotenceAndAtomicity(t *testing.T) {
	a := world().node(t)
	note := Note{Request: "write-example", Kind: "goal", Text: "visible synthetic evidence"}
	first, err := a.Remember(note)
	check(t, err)
	a.restart(t)
	same, err := a.Remember(note)
	check(t, err)
	if same != first {
		t.Fatal("duplicate created")
	}
	note.Text = "changed"
	_, err = a.Remember(note)
	want(t, err, p.ErrConflict)
	note.Request = "another-id"
	note.Supersedes = []string{first, p.RandomID()}
	_, err = a.Remember(note)
	want(t, err, p.ErrMissing)
	item, err := a.Inspect(first)
	check(t, err)
	if item.State != "current" || a.status(t).Memories != 1 {
		t.Fatal("partial graph update")
	}
	note.Supersedes = []string{first, first}
	_, err = a.Remember(note)
	want(t, err, p.ErrConflict)
	_, err = a.Recall(strings.Repeat("x", 1025), 2)
	want(t, err, p.ErrInvalid)
	_, err = a.Recall("bearer "+strings.Repeat("z", 20), 2)
	want(t, err, p.ErrPrivate)
	_, err = a.Recall("test", 17)
	want(t, err, p.ErrInvalid)
}
func TestConcurrentRetriesAndBoundedHotIndex(t *testing.T) {
	a := world().node(t)
	n := Note{Request: "same-local-key", Kind: "preference", Text: "one copy"}
	var wg sync.WaitGroup
	answers := make(chan string, 32)
	for range cap(answers) {
		wg.Go(func() {
			id, err := a.Remember(n)
			if err != nil {
				t.Error(err)
			}
			answers <- id
		})
	}
	wg.Wait()
	close(answers)
	first := <-answers
	for id := range answers {
		if id != first {
			t.Fatal("idempotency")
		}
	}
	if a.status(t).Memories != 1 {
		t.Fatal("duplicate row")
	}
	for i := range 150 {
		a.note(t, fmt.Sprintf("common topic revision%d", i))
	}
	result, err := a.Recall("common revision10", 1)
	check(t, err)
	if !result.Partial || result.Postings != 97 || len(result.Hits) != 1 || !strings.Contains(result.Hits[0].Record.Text, "revision10") {
		t.Fatal("unbounded or missed rare term")
	}
}
func TestPrivateLocalGraphNeverTravels(t *testing.T) {
	f := world()
	a, b := f.node(t), f.node(t)
	pair(t, a, b)
	secret := a.note(t, "undisclosed synthetic context")
	r, err := a.Remember(Note{Request: "disclose-one", Kind: "note", Text: "public example", Links: Links{Related: []string{secret}}})
	check(t, err)
	msg := a.send(t, b, r)
	a.retry(t, msg.ID, "saved")
	items, err := b.Receive(0, 1)
	check(t, err)
	raw, err := p.Encode(items)
	check(t, err)
	if bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte("undisclosed")) {
		t.Fatal("leaked private relation")
	}
	if b.status(t).Memories != 0 {
		t.Fatal("automatic import")
	}
	check(t, b.Accept(msg.ID, []string{r}))
	imported, err := b.Inspect(r)
	check(t, err)
	if len(imported.Related) > 0 || imported.Local || imported.Record.Author != a.ID() {
		t.Fatal("invalid provenance")
	}
}
