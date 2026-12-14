package api

import (
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

const (
	sessionLimit = 16
	sessionTTL   = 30 * time.Minute
)

type sessionNote struct {
	text, topic, aka string
	until            time.Time
}

// Session holds one host's temporary notes. It has no handle to a profile.
type Session struct {
	mu    sync.Mutex
	notes []sessionNote // oldest write first
	timer *time.Timer
}

func NewSession() *Session { return &Session{} }

// Clear drops references to the notes, including while the host is idle.
// It cannot erase copies already returned to a caller.
func (s *Session) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	clear(s.notes)
	s.notes = nil
}

func (s *Session) expire(now time.Time) {
	s.notes = slices.DeleteFunc(s.notes, func(n sessionNote) bool { return !now.Before(n.until) })
}

// A single timer cleans up idle sessions. Every operation also checks the
// deadline under the lock, so a delayed callback never extends a note's life.
func (s *Session) sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(time.Now())
	if len(s.notes) == 0 {
		s.timer = nil
		return
	}
	s.timer.Reset(time.Until(s.notes[0].until))
}

func (s *Session) call(op string, args []byte) any {
	if op != "remember" && op != "recall" {
		return failure(p.ErrAuth)
	}
	var a map[string]string
	if len(args) > 4096 || p.Decode(args, &a) != nil {
		return failure(p.ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.expire(now)
	if op == "recall" {
		if len(a) != 1 {
			return failure(p.ErrInvalid)
		}
		if err := p.Text(a["query"], 256); err != nil {
			return failure(err)
		}
		return s.find(sessionFold(a["query"]))
	}
	for key := range a {
		if key != "text" && key != "topic" && key != "aka" {
			return failure(p.ErrInvalid)
		}
	}
	if err := p.Text(a["text"], 1024); err != nil {
		return failure(err)
	}
	if err := sessionLabel(a, "topic", 64); err != nil {
		return failure(err)
	}
	if err := sessionLabel(a, "aka", 128); err != nil {
		return failure(err)
	}
	n := sessionNote{a["text"], a["topic"], a["aka"], now.Add(sessionTTL)}
	topic := sessionFold(n.topic)
	s.notes = slices.DeleteFunc(s.notes, func(old sessionNote) bool {
		if topic != "" {
			return sessionFold(old.topic) == topic
		}
		return old.topic == "" && old.text == n.text && old.aka == n.aka
	})
	if len(s.notes) >= sessionLimit {
		return failure(p.ErrCapacity)
	}
	s.notes = append(s.notes, n)
	if s.timer == nil {
		s.timer = time.AfterFunc(time.Until(n.until), s.sweep)
	}
	return object{"ok": true, "scope": "session", "untrusted": true, "saved": true}
}

func sessionLabel(a map[string]string, key string, limit int) error {
	value, ok := a[key]
	if !ok {
		return nil
	}
	if err := p.Text(value, limit); err != nil {
		return err
	}
	word := false
	for _, r := range value {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == '"' || r == '\\' {
			return p.ErrInvalid
		}
		word = word || unicode.IsLetter(r) || unicode.IsNumber(r)
	}
	if !word {
		return p.ErrInvalid
	}
	return nil
}

func sessionFold(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func (s *Session) find(query string) object {
	hits := []preview{}
	partial := false
	for _, n := range slices.Backward(s.notes) {
		if !strings.Contains(sessionFold(n.text), query) && !strings.Contains(sessionFold(n.topic), query) &&
			!strings.Contains(sessionFold(n.aka), query) {
			continue
		}
		if len(hits) == 2 {
			partial = true
			break
		}
		item := excerpt(n.text, "session")
		item.Topic = n.topic
		hits = append(hits, item)
	}
	for i := range hits {
		hits[i].Review = hits[i].Short || len(hits) > 1
	}
	return object{"ok": true, "scope": "session", "untrusted": true, "hits": hits,
		"ambiguous": len(hits) > 1, "partial": partial}
}
