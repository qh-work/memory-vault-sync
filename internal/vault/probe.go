package vault

import (
	"context"
	"sync"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/overlay"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// A silent path may consume its own timeout. Later, independent queries can
// advance after a short grace period. All validation and plan changes stay on
// this goroutine so arrivals cannot race one another or escape the work cap.
const (
	maxInflight  = 3 * overlay.Parallel
	hedgeDelay   = 250 * time.Millisecond
	probeTimeout = 2500 * time.Millisecond
)

type probeResult struct {
	turn  int
	card  p.Card
	reply p.Response
	err   error
}

func (v *Vault) probe(parent context.Context, plan *overlay.Plan, req p.Request, satisfied func() bool, visit func(probeResult) error) error {
	ctx, cancel := context.WithCancel(parent)
	replies := make(chan probeResult, maxInflight)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	pending := 0
	for turn := 1; ctx.Err() == nil; turn++ {
		var batch []p.Card
		if pending <= maxInflight-overlay.Parallel {
			batch = plan.Next()
			// Once the live frontier is exhausted and a signed answer arrived,
			// outstanding stragglers may be cancelled. This can return an older
			// valid card, so callers still pin a minimum revision independently.
			if len(batch) == 0 && pending > 0 && satisfied() {
				return nil
			}
		}
		for _, card := range batch {
			pending++
			workers.Go(func() {
				call, stop := context.WithTimeout(ctx, probeTimeout)
				defer stop()
				r, err := v.exchange(call, card, req)
				replies <- probeResult{turn, card, r, err}
			})
		}
		if pending == 0 {
			return nil
		}
		outstanding := len(batch)
		var grace <-chan time.Time
		if outstanding > 0 && pending <= maxInflight-overlay.Parallel {
			grace = time.After(hedgeDelay)
		}
	wait:
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-grace:
				break wait
			case r := <-replies:
				pending--
				if err := visit(r); err != nil {
					return err
				}
				if r.turn == turn {
					outstanding--
				}
				if outstanding == 0 {
					break wait
				}
				if grace == nil && pending <= maxInflight-overlay.Parallel {
					grace = time.After(hedgeDelay)
				}
			}
		}
	}
	return nil
}
