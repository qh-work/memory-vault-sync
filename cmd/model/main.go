// Command model evaluates a logical routing model. It creates no network
// listeners and is deliberately separate from cmd/measure's TLS experiments.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/qh-work/memory-vault-sync/internal/overlay"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

type space struct {
	power    int
	salt     uint64
	expected uint64
	cluster  uint
	spread   int
}

func (s space) size() uint64 { return 1 << s.power }
func (s space) card(rank uint64) p.Card {
	var raw [32]byte
	binary.BigEndian.PutUint64(raw[:8], rank<<(64-s.power))
	return p.Card{Address: p.Address{ID: hex.EncodeToString(raw[:])}}
}
func (s space) rank(c p.Card) uint64 {
	n, _ := strconv.ParseUint(c.ID[:16], 16, 64)
	return n >> (64 - s.power)
}

// There is one virtual router in every h-bit prefix. A router's XOR bucket
// contains a reproducible uniform sample of distinct members. Sampling depends
// on the node, bucket and experiment seed only, never the lookup's answer.
func (s space) bucket(a uint64, bit int) []uint64 {
	count := uint64(1) << bit
	base := (a ^ count) &^ (count - 1)
	if s.expected != 0 {
		return s.sample(base, count, a, bit)
	}
	take := min(overlay.BucketSize, count)
	peers := make([]uint64, 0, take)
	if count <= overlay.BucketSize {
		for j := range count {
			peers = append(peers, base+j)
		}
	} else {
		rng := rand.New(rand.NewPCG(a, s.salt^uint64(bit)))
		for uint64(len(peers)) < take {
			n := base + rng.Uint64N(count)
			if !slices.Contains(peers, n) {
				peers = append(peers, n)
			}
		}
	}
	return peers
}

func (s space) hints(a, target uint64) []p.Card {
	prefix := bits.Len64(a^target) - 1
	var out []p.Card
	visit := func(bit int) {
		for _, other := range s.bucket(a, bit) {
			out = append(out, s.card(other))
		}
	}
	if prefix >= 0 {
		visit(prefix)
	}
	for bit := 0; bit < s.power && len(out) < overlay.BucketSize; bit++ {
		if bit != prefix {
			visit(bit)
		}
	}
	overlay.Sort(out, s.card(target).ID)
	return out[:min(len(out), overlay.BucketSize)]
}

// Use exactly the production shortlist, convergence rule and work bound.
// The offline set is fixed for a trial and independent of route choices.
func (s space) walk(target uint64, seeds []p.Card, drop, budget int) *overlay.Plan {
	plan := overlay.NewBounded("", s.card(target).ID, seeds, budget)
	for batch := plan.Next(); len(batch) > 0; batch = plan.Next() {
		for _, router := range batch {
			n := s.rank(router)
			if drop > 0 && rand.New(rand.NewPCG(n>>s.cluster, s.salt^0xfedcba9876543210)).IntN(100) < drop {
				continue
			}
			plan.Responded(router)
			for _, hint := range s.hints(n, target) {
				plan.Offer(hint)
			}
		}
	}
	return plan
}

type result struct {
	Spread     int          `json:"spread,omitzero"`
	Fallbacks  int          `json:"used_fallback,omitzero"`
	Short      int          `json:"incomplete_publications,omitzero"`
	SubBudget  int          `json:"position_budget_exhaustions,omitzero"`
	Expected   string       `json:"expected_routers,omitempty"`
	Cluster    uint         `json:"shared_failure_suffix_bits,omitzero"`
	Seeds      int          `json:"bootstrap_per_side"`
	Copies     int          `json:"replicas"`
	Bits       int          `json:"prefix_bits"`
	Population string       `json:"virtual_routers,omitempty"`
	Offline    int          `json:"offline_percent"`
	Trials     int          `json:"trials"`
	Found      int          `json:"resolved"`
	SeedLoss   int          `json:"no_seed_response"`
	Budget     int          `json:"budget_exhaustions"`
	Queries    distribution `json:"queries"`
	Rounds     distribution `json:"rounds"`
}
type distribution struct {
	P50 int `json:"p50"`
	P95 int `json:"p95"`
	Max int `json:"max"`
}

func summarize(values []int) distribution {
	slices.Sort(values)
	n := len(values)
	return distribution{values[(n-1)/2], values[(95*n-1)/100], values[n-1]}
}
func simulate(power, trials int, salt uint64, drops []int, entrances, copies int) []result {

	return simulation(space{power: power}, trials, salt, drops, entrances, copies)
}

func simulation(cfg space, trials int, salt uint64, drops []int, entrances, copies int) []result {
	power := cfg.power
	cases := make([]result, len(drops))
	calls := make([][]int, len(drops))
	rounds := make([][]int, len(drops))
	for i, d := range drops {
		cases[i] = result{Seeds: entrances, Copies: copies, Bits: power, Population: strconv.FormatUint(uint64(1)<<power, 10), Offline: d, Trials: trials}
		if cfg.expected > 0 {
			cases[i].Population = ""
			cases[i].Expected = strconv.FormatUint(cfg.expected, 10)
			cases[i].Cluster = cfg.cluster
			cases[i].Spread = max(1, cfg.spread)
		}
	}
	for trial := range trials {
		rng := rand.New(rand.NewPCG(uint64(power)^salt, uint64(trial)))
		s := cfg
		s.salt = rng.Uint64()
		target := rng.Uint64N(s.size())
		var seeds []p.Card
		for len(seeds) < 2*entrances {
			n := rng.Uint64N(s.size())
			if !s.exists(n) {
				continue
			}
			c := s.card(n)
			if !slices.ContainsFunc(seeds, func(x p.Card) bool { return c.ID == x.ID }) {
				seeds = append(seeds, c)
			}
		}
		// Place through an independent lookup from disjoint seed addresses.
		var publishing, reading []p.Card
		for k, seed := range seeds {
			if k%2 == 0 {
				publishing = append(publishing, seed)
			} else {
				reading = append(reading, seed)
			}
		}
		spread := max(cfg.spread, 1)
		targets := make([]uint64, spread)
		holders := map[string]bool{}
		used := 0
		for index := range spread {
			position := overlay.Position(s.card(target).ID, index)
			targets[index] = s.rank(p.Card{Address: p.Address{ID: position}})
			limit := overlay.PositionBudget(spread, index, used)
			publish := s.walk(targets[index], publishing, 0, limit)
			used += publish.Queries
			needed := (copies - len(holders) + spread - index - 1) / (spread - index)
			for _, c := range publish.Closest() {
				if needed == 0 {
					break
				}
				if holders[c.ID] {
					continue
				}
				holders[c.ID] = true
				needed--
			}
		}
		for i, d := range drops {
			if len(holders) != copies {
				cases[i].Short++
			}
			queries, batches, responded := 0, 0, false
			for index, position := range targets {
				limit := overlay.PositionBudget(spread, index, queries)
				read := s.walk(position, reading, d, limit)
				queries += read.Queries
				batches += read.Rounds
				if index == 1 {
					cases[i].Fallbacks++
				}
				if read.Exhausted {
					if queries == overlay.MaxQueries {
						cases[i].Budget++
					} else {
						cases[i].SubBudget++
					}
				}
				if len(read.Closest()) != 0 {
					responded = true
				}
				hit := false
				for id := range holders {
					if read.Answered(id) {
						hit = true
						break
					}
				}
				if hit {
					cases[i].Found++
					break
				}
			}
			if !responded {
				cases[i].SeedLoss++
			}
			calls[i] = append(calls[i], queries)
			rounds[i] = append(rounds[i], batches)
		}
	}
	for i := range cases {
		cases[i].Queries = summarize(calls[i])
		cases[i].Rounds = summarize(rounds[i])
	}
	return cases
}

func main() {
	expected := flag.String("expected", "", "sparse model only, comma-separated expected populations from 1024 to 2^58")
	powers := flag.String("powers", "20,30,40,44,48,52,56", "comma-separated prefix widths from 8 through 62")
	trials := flag.Int("trials", 1000, "independent trials at each population")
	seed := flag.Uint64("seed", 4815, "reproducible simulation seed")
	flag.Parse()
	if *trials < 1 || *trials > 100000 {
		fmt.Fprintln(os.Stderr, "invalid trials")
		os.Exit(2)
	}
	var results []result
	scope := "logical_uniform_prefix_model_only"
	if *expected != "" {
		scope = "logical_sparse_prefix_model_only"
		for _, value := range strings.Split(*expected, ",") {
			population, err := strconv.ParseUint(value, 10, 64)
			if err != nil || population < 1024 || population > 1<<58 {
				fmt.Fprintln(os.Stderr, "invalid population")
				os.Exit(2)
			}
			for _, spread := range []int{1, 3} {
				cfg := space{power: bits.Len64(population-1) + 3, expected: population, spread: spread}
				results = append(results, simulation(cfg, *trials, *seed, []int{0, 10, 30}, 6, 5)...)
				cfg.cluster = 10
				results = append(results, simulation(cfg, *trials, *seed, []int{10, 30}, 6, 5)...)
			}
		}
	} else {
		for _, s := range strings.Split(*powers, ",") {
			n, err := strconv.Atoi(s)
			if err != nil || n < 8 || n > 62 {
				fmt.Fprintln(os.Stderr, "invalid prefix")
				os.Exit(2)
			}
			results = append(results, simulate(n, *trials, *seed, []int{0, 10, 30}, 3, 3)...)
			results = append(results, simulate(n, *trials, *seed, []int{0, 10, 30}, 6, 5)...)
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if enc.Encode(map[string]any{
		"scope": scope, "seed": *seed, "bucket": overlay.BucketSize, "parallel": overlay.Parallel,
		"max_queries": overlay.MaxQueries, "shortlist": overlay.Shortlist, "results": results,
	}) != nil {
		os.Exit(1)
	}
}
