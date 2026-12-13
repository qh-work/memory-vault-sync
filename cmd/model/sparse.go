package main

import (
	"math/rand/v2"
	"slices"

	"github.com/qh-work/memory-vault-sync/internal/overlay"
)

// The sparse model leaves most positions empty. A fixed trial seed defines
// membership lazily, with expected occupancy N/2^h in (1/16,1/8]. It is
// independent of publication, target choice and the availability mask.
func (s space) exists(n uint64) bool {
	if s.expected == 0 {
		return true
	}
	// SplitMix64 finalization is used only to mix synthetic node positions.
	z := n + s.salt
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return (z^(z>>31))>>(64-s.power) < s.expected
}

// Sample without replacement. Small sparse buckets are enumerated. Limit
// large-bucket sampling to 1024 draws, even if the sample is underfull.
func (s space) sample(base, count, a uint64, bit int) []uint64 {
	rng := rand.New(rand.NewPCG(a, s.salt^uint64(bit)))
	out := make([]uint64, 0, overlay.BucketSize)
	if count <= 256 {
		for i := range count {
			if s.exists(base + i) {
				out = append(out, base+i)
			}
		}
		if len(out) > overlay.BucketSize {
			rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
			out = out[:overlay.BucketSize]
		}
	} else {
		for range 1024 {
			n := base + rng.Uint64N(count)
			if s.exists(n) && !slices.Contains(out, n) {
				out = append(out, n)
				if len(out) == overlay.BucketSize {
					break
				}
			}
		}
	}
	return out
}
