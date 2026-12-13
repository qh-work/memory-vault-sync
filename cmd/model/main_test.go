package main

import (
	"math/bits"
	"reflect"
	"testing"

	"github.com/qh-work/memory-vault-sync/internal/overlay"
)

func TestLogicalBucketsAtLargeRanks(t *testing.T) {
	for _, power := range []int{8, 44, 56, 62} {
		s := space{power: power, salt: 9035}
		for _, a := range []uint64{0, s.size() - 1, s.size() / 5} {
			if s.rank(s.card(a)) != a {
				t.Fatal("lost precision")
			}
			for bit := range power {
				seen := map[uint64]bool{}
				for _, n := range s.bucket(a, bit) {
					if n >= s.size() || bits.Len64(a^n) != bit+1 || seen[n] {
						t.Fatal("not a unique member of this bucket")
					}
					seen[n] = true
				}
				if len(seen) != min(overlay.BucketSize, 1<<bit) {
					t.Fatal("bucket size")
				}
			}
		}
	}
}
func TestSimulationControls(t *testing.T) {
	run := func() []result { return simulate(44, 10, 4815, []int{0, 100}, 6, 5) }
	a := run()
	if a[0].Found != 10 || a[0].Budget != 0 || a[1].Found != 0 || a[1].SeedLoss != 10 || a[1].Queries.Max != 6 || !reflect.DeepEqual(a, run()) {
		t.Fatal("invalid controls")
	}
}

func TestSparseOccupancyAndWorkLimit(t *testing.T) {
	cfg := space{power: 47, salt: 17, expected: 10000000000000, spread: 3, cluster: 10}
	exists := 0
	for i := range uint64(4096) {
		if cfg.exists(i) {
			exists++
		}
	}
	if exists < 200 || exists > 400 {
		t.Fatalf("unexpected occupancy %d", exists)
	}
	for bit := range cfg.power {
		for _, n := range cfg.bucket(121, bit) {
			if !cfg.exists(n) || bits.Len64(n^121) != bit+1 {
				t.Fatal("non-member or distance mismatch")
			}
		}
	}
	a := simulation(cfg, 16, 4815, []int{0, 30, 100}, 6, 5)
	if a[0].Found != 16 || a[0].Short != 0 || a[2].SeedLoss != 16 || a[2].Found != 0 || a[2].Fallbacks != 16 {
		t.Fatal("control failed")
	}
	for _, r := range a {
		if r.Queries.Max > overlay.MaxQueries {
			t.Fatal("exceeded shared work cap")
		}
	}
}
