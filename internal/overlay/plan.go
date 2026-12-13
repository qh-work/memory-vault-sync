// Package overlay implements the bounded XOR search shared by live routing
// and the logical scale model. Callers validate 256-bit identities before use.
package overlay

import (
	"slices"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

const (
	BucketSize = 8
	Parallel   = 3
	MaxQueries = 192
	Shortlist  = 32
	MaxSpread  = 3
)

func nibble(x byte) byte {
	if x <= '9' {
		return x - '0'
	}
	return x - 'a' + 10
}

// Compare uses the first differing nibble of two canonical hex IDs.
func Compare(a, b, target string) int {
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			x, y, t := nibble(a[i]), nibble(b[i]), nibble(target[i])
			return int(x^t) - int(y^t)
		}
	}
	return 0
}
func Sort(cards []p.Card, target string) {
	slices.SortFunc(cards, func(a, b p.Card) int { return Compare(a.ID, b.ID, target) })
}

type Plan struct {
	target    string
	limit     int
	pending   []p.Card
	live      []p.Card
	seen      map[string]bool
	Queries   int
	Rounds    int
	Exhausted bool
}

func New(self, target string, seeds []p.Card) *Plan {
	return NewBounded(self, target, seeds, MaxQueries)
}

// All positions in a discovery request share the same hard query limit.
// Unused budget at a fast position rolls forward to the remaining positions.
func PositionBudget(spread, index, used int) int {
	return (MaxQueries - used) / (spread - index)
}

func Position(id string, index int) string {
	if index == 0 {
		return id
	}
	return p.Digest([]byte(p.ALPN + "\x00position\x00" + id + string([]byte{byte(index)})))
}

func NewBounded(self, target string, seeds []p.Card, limit int) *Plan {
	q := &Plan{target: target, limit: min(limit, MaxQueries), seen: map[string]bool{self: true}}
	for _, c := range seeds {
		q.Offer(c)
	}
	return q
}
func (q *Plan) Seen(id string) bool { return q.seen[id] }
func (q *Plan) Offer(c p.Card) {
	if !q.seen[c.ID] {
		q.seen[c.ID] = true
		q.pending = append(q.pending, c)
	}
}
func (q *Plan) Responded(c p.Card) { q.live = append(q.live, c) }
func (q *Plan) Closest() []p.Card {
	Sort(q.live, q.target)
	return q.live[:min(len(q.live), BucketSize)]
}

// Stop when no untried peer improves the live k-nearest frontier. A hard
// work limit remains independent of population, including for hostile hints.
func (q *Plan) Next() []p.Card {
	if len(q.pending) == 0 {
		return nil
	}
	Sort(q.pending, q.target)
	best := q.Closest()
	if len(best) == BucketSize && Compare(q.pending[0].ID, best[BucketSize-1].ID, q.target) > 0 {
		return nil
	}
	if q.Queries >= q.limit {
		q.Exhausted = true
		return nil
	}
	if len(q.pending) > Shortlist {
		q.pending = q.pending[:Shortlist]
	}
	n := min(Parallel, len(q.pending), q.limit-q.Queries)
	next := slices.Clone(q.pending[:n])
	q.pending = q.pending[n:]
	q.Queries += n
	q.Rounds++
	return next
}

// Answered also counts a live holder encountered before convergence.
func (q *Plan) Answered(id string) bool {
	return slices.ContainsFunc(q.live, func(c p.Card) bool { return c.ID == id })
}
