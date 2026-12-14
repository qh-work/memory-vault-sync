package api

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func freshSession(t *testing.T) *Session {
	t.Helper()
	s := NewSession()
	t.Cleanup(s.Clear)
	return s
}

func sessionResult(t *testing.T, s *Session, op string, args object) object {
	t.Helper()
	b, err := p.Encode(args)
	if err != nil {
		t.Fatal(err)
	}
	got := s.call(op, b)
	r, ok := got.(object)
	if !ok || r["ok"] != true || r["scope"] != "session" || r["untrusted"] != true {
		t.Fatalf("unexpected session response: %v", got)
	}
	if op == "remember" && r["saved"] != true {
		t.Fatal("write not acknowledged")
	}
	return r
}

func sessionHits(t *testing.T, s *Session, query string) []preview {
	t.Helper()
	return sessionResult(t, s, "recall", object{"query": query})["hits"].([]preview)
}

func TestSessionIsolationReplacementAndClear(t *testing.T) {
	a, b := freshSession(t), freshSession(t)
	first := object{"text": "蓝色样品", "topic": "Atlas  色彩", "aka": "Ocean"}
	sessionResult(t, a, "remember", first)
	if len(sessionHits(t, b, "样品")) != 0 {
		t.Fatal("leaked between sessions")
	}
	for _, query := range []string{"海洋", "样品 Ocean"} {
		if len(sessionHits(t, a, query)) != 0 {
			t.Fatal("matched a different phrase or across fields")
		}
	}
	for _, query := range []string{"样品", "ATLAS", "oCEan"} {
		hits := sessionHits(t, a, query)
		if len(hits) != 1 || hits[0].From != "session" || hits[0].Text != first["text"] || hits[0].Review {
			t.Fatal("expected one temporary match")
		}
	}
	sessionResult(t, a, "remember", object{"text": "绿色样品", "topic": "atlas 色彩"})
	if len(sessionHits(t, a, "蓝色")) != 0 || len(sessionHits(t, a, "Ocean")) != 0 {
		t.Fatal("replacement retained old text or alias")
	}
	if hits := sessionHits(t, a, "色彩"); len(hits) != 1 || hits[0].Text != "绿色样品" {
		t.Fatal("missing replacement")
	}
	sessionResult(t, b, "remember", first)
	a.Clear()
	a.Clear()
	if len(sessionHits(t, a, "样品")) != 0 || len(sessionHits(t, b, "样品")) != 1 || a.timer != nil {
		t.Fatal("clearing one session changed another or left live state")
	}
}

func TestSessionExpiryAndCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := freshSession(t)
		for i := range 16 {
			sessionResult(t, s, "remember", object{"text": "initial", "topic": fmt.Sprintf("item%d", i)})
		}
		if got := s.call("remember", []byte(`{"text":"overflow"}`)); got != failure(p.ErrCapacity) {
			t.Fatal("accepted a seventeenth note")
		}
		time.Sleep(10 * time.Minute)
		sessionResult(t, s, "remember", object{"text": "revised", "topic": "ITEM1"})
		time.Sleep(20*time.Minute - time.Nanosecond)
		if len(sessionHits(t, s, "initial")) == 0 || len(sessionHits(t, s, "overflow")) != 0 {
			t.Fatal("an unexpired note was evicted or a rejected write survived")
		}
		time.Sleep(time.Nanosecond)
		if len(sessionHits(t, s, "initial")) != 0 || len(sessionHits(t, s, "revised")) != 1 {
			t.Fatal("read renewed a note or replacement expired early")
		}
		for range 2 {
			sessionResult(t, s, "remember", object{"text": "fresh"})
		}
		if len(sessionHits(t, s, "fresh")) != 1 {
			t.Fatal("identical unlabelled writes consumed two slots")
		}
		time.Sleep(30 * time.Minute)
		synctest.Wait()
		if len(s.notes) != 0 || s.timer != nil {
			t.Fatal("idle session retained expired notes")
		}
	})
}

func TestSessionStrictArguments(t *testing.T) {
	s := freshSession(t)
	for _, tc := range []struct {
		op, args string
		err      error
	}{
		{"send", `{"text":"no"}`, p.ErrAuth},
		{"clear", `{}`, p.ErrAuth},
		{"remember", `{"text":"x","request":"unused123"}`, p.ErrInvalid},
		{"remember", `{"text":"x","text":"y"}`, p.ErrInvalid},
		{"remember", `{"Text":"case"}`, p.ErrInvalid},
		{"remember", `{"text":"x","topic":null}`, p.ErrInvalid},
		{"remember", `{"text":"x","aka":""}`, p.ErrInvalid},
		{"remember", `{"text":"x","topic":"tab\there"}`, p.ErrInvalid},
		{"remember", `{"text":"x","aka":"x\u202ey"}`, p.ErrInvalid},
		{"remember", `{"text":"x","topic":"!!!"}`, p.ErrInvalid},
		{"remember", `{"text":"x","topic":"` + strings.Repeat("a", 65) + `"}`, p.ErrInvalid},
		{"remember", `{"text":"x","aka":"` + strings.Repeat("文", 43) + `"}`, p.ErrInvalid},
		{"remember", `{"text":"` + strings.Repeat("文", 342) + `"}`, p.ErrInvalid},
		{"remember", `{"text":"password:abcdef"}`, p.ErrPrivate},
		{"remember", `{"text":"x","aka":"password:abcdef"}`, p.ErrPrivate},
		{"recall", `{"query":"password:abcdef"}`, p.ErrPrivate},
		{"recall", `{"query":"x","topic":"y"}`, p.ErrInvalid},
		{"recall", `{"query":"x"}{}`, p.ErrInvalid},
		{"recall", `{"query":"` + strings.Repeat("a", 257) + `"}`, p.ErrInvalid},
		{"recall", `{"query":"  "}`, p.ErrInvalid},
		{"recall", `{"query":null}`, p.ErrInvalid},
	} {
		if got := s.call(tc.op, []byte(tc.args)); got != failure(tc.err) {
			t.Fatalf("expected %s for %s, got %v", tc.err, tc.op, got)
		}
	}
	if len(s.notes) != 0 || s.timer != nil {
		t.Fatal("rejected call changed the session")
	}
}

func TestSessionBoundedAmbiguousAndTruncatedResults(t *testing.T) {
	s := freshSession(t)
	for i := range 3 {
		topic := strings.Repeat("t", 63) + fmt.Sprint(i)
		sessionResult(t, s, "remember", object{
			"text": "x" + strings.Repeat("文", 341), "topic": topic, "aka": strings.Repeat("s", 128),
		})
		r := sessionResult(t, s, "recall", object{"query": "x"})
		hits := r["hits"].([]preview)
		if r["ambiguous"] != (i >= 1) || r["partial"] != (i >= 2) || len(hits) != min(2, i+1) || hits[0].Topic != topic {
			t.Fatal("missing ambiguity or incorrect ordering")
		}
		for _, h := range hits {
			if !h.Review || !h.Short || !utf8.ValidString(h.Text) {
				t.Fatal("missing warning or broken UTF-8")
			}
		}
		if raw, err := p.Encode(r); err != nil || len(raw) > 1024 {
			t.Fatal("response exceeded compact budget")
		}
	}
}

func TestSessionConcurrentAccess(t *testing.T) {
	s := freshSession(t)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			s.call("remember", []byte(`{"text":"example","topic":"test"}`))
			s.call("recall", []byte(`{"query":"example"}`))
			s.Clear()
		})
	}
	wg.Wait()
	if len(sessionHits(t, s, "test")) != 0 {
		t.Fatal("concurrent clear lost")
	}
}
