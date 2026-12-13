package overlay

import (
	"fmt"
	"math/big"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func node(n int) p.Card { return p.Card{Address: p.Address{ID: fmt.Sprintf("%064x", n)}} }

func TestDistanceIsFullUnsignedXOR(t *testing.T) {
	for range 1000 {
		a, b, tgt := p.RandomID(), p.RandomID(), p.RandomID()
		toInt := func(id string) *big.Int { n, _ := new(big.Int).SetString(id, 16); return n }
		dist := func(id string) *big.Int { return new(big.Int).Xor(toInt(id), toInt(tgt)) }
		cmp := Compare(a, b, tgt)
		if cmp < 0 != (dist(a).Cmp(dist(b)) < 0) || Compare(b, a, tgt) != -cmp || Compare(a, a, tgt) != 0 {
			t.Fatal("wrong distance")
		}
	}
}

func TestShortlistBudgetAndConvergence(t *testing.T) {
	q := New(node(0).ID, node(1).ID, []p.Card{node(0), node(2), node(2)})
	for i := 3; i <= 100; i++ {
		q.Offer(node(i))
	}
	for n := 0; ; n++ {
		batch := q.Next()
		if len(batch) == 0 {
			break
		}
		if len(batch) > Parallel || len(q.pending)+len(batch) > Shortlist {
			t.Fatal("unbounded shortlist")
		}
		for _, card := range batch {
			if card.ID == node(0).ID || q.Answered(card.ID) {
				t.Fatal("duplicate/self")
			}
			q.Responded(card)
		}
	}
	if len(q.Closest()) != BucketSize || q.Queries > BucketSize+Parallel-1 || q.Exhausted {
		t.Fatal("failed convergence")
	}
	stalled := New("", node(0).ID, []p.Card{node(1)})
	for step := 2; len(stalled.Next()) > 0; step++ {
		if step > MaxQueries+1 {
			t.Fatal("escaped budget")
		}
		stalled.Offer(node(step))
	}
	if !stalled.Exhausted || stalled.Queries != MaxQueries {
		t.Fatal("budget enforcement")
	}
}
