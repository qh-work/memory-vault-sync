package main

import (
	"bytes"
	"math/rand/v2"
	"sync"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

type routeStats struct {
	LatencyMS  float64 `json:"lookup_delay_ms"`
	Silent     int     `json:"timed_out_routers"`
	Spread     int     `json:"spread"`
	Seeds      int     `json:"bootstrap_per_side"`
	Copies     int     `json:"replicas"`
	Routers    int     `json:"routers"`
	Stopped    int     `json:"stopped_after_publication"`
	Joined     int     `json:"routers_admitted_after_genesis"`
	MaxTable   int64   `json:"max_learned_routes"`
	MaxCards   int64   `json:"max_cards_per_router"`
	Published  int     `json:"published_copies"`
	Found      int     `json:"resolved"`
	Rounds     int     `json:"total_lookup_rounds"`
	Calls      int     `json:"total_lookup_requests"`
	MaxCalls   int     `json:"max_lookup_requests"`
	Fallbacks  int     `json:"used_fallback"`
	NoLiveSeed int     `json:"no_seed_response"`
}

func parallel(n, workers int, fn func(int) error) error {
	jobs := make(chan int, n)
	for i := range n {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	failures := make([]error, n)
	for range min(workers, n) {
		wg.Go(func() {
			for i := range jobs {
				failures[i] = fn(i)
			}
		})
	}
	wg.Wait()
	for _, err := range failures {
		if err != nil {
			return err
		}
	}
	return nil
}

func seeds(agent *endpoint, introduce bool, routers ...*endpoint) error {
	for _, seed := range routers {
		if err := agent.Trust(seed.ID(), v.Peer{Card: seed.card, Allow: v.Permissions{Router: true, Introduce: introduce}}, false); err != nil {
			return err
		}
	}
	return nil
}

// No participant gets a global roster or a precomputed nearest router. Each
// new router starts with at most two existing addresses. Publishers and readers
// start from disjoint groups of uniform random bootstraps.
func (e *experiment) overlay(out *report, count, drop, entrances, copies, spread int, lag time.Duration, silent bool) error {
	started := time.Now()
	out.Mode = "routed_tls"
	r := &routeStats{Routers: count, Seeds: entrances, Copies: copies, Spread: spread}
	out.Routing = r
	rng := rand.New(rand.NewPCG(17, 39))
	routers := make([]*endpoint, count)
	for i := range routers {
		router, err := e.create(true, true)
		if err != nil {
			return err
		}
		routers[i] = router
	}
	var mu sync.Mutex
	for start := 1; start < count; {
		width := min(start, count-start, out.Workers)
		for _, node := range routers[start : start+width] {
			known := rng.Perm(start)
			for _, s := range known[:min(start, 2)] {
				if err := seeds(node, true, routers[s]); err != nil {
					return err
				}
			}
		}
		err := parallel(width, out.Workers, func(j int) error {
			joined, err := routers[start+j].Join(e.ctx)
			if err != nil {
				return err
			}
			mu.Lock()
			if joined.Admitted > 0 {
				r.Joined++
			}
			mu.Unlock()
			return nil
		})
		if err != nil {
			return err
		}
		start += width
	}
	pairs := make([]pair, out.Agents/2)
	for i := range pairs {
		a, err := e.open(true)
		if err != nil {
			return err
		}
		b, err := e.open(true)
		if err != nil {
			return err
		}
		known := rng.Perm(count)
		for n := range entrances {
			if err := seeds(a, false, routers[known[n*2]]); err != nil {
				return err
			}
			if err := seeds(b, false, routers[known[n*2+1]]); err != nil {
				return err
			}
		}
		pairs[i] = pair{a: a, b: b}
	}
	if err := parallel(len(pairs), out.Workers, func(j int) error {
		b := pairs[j].b
		pub, err := b.Announce(e.ctx, copies, spread)
		if err != nil {
			return err
		}
		mu.Lock()
		r.Published += pub.Published
		mu.Unlock()
		return nil
	}); err != nil {
		return err
	}
	for _, node := range routers {
		st, err := node.Status()
		if err != nil {
			return err
		}
		r.MaxTable = max(r.MaxTable, st.LearnedRoutes)
		r.MaxCards = max(r.MaxCards, st.PublishedCards)
	}
	r.LatencyMS = round(float64(lag) / float64(time.Millisecond))
	for _, router := range routers {
		router.lookupDelay.Store(int64(lag))
	}
	for _, i := range rng.Perm(count)[:count*drop/100] {
		if silent {
			routers[i].lookupDelay.Store(int64(3 * time.Second))
			r.Silent++
			continue
		}
		routers[i].stop()
		<-routers[i].done
		r.Stopped++
	}
	out.Setup = round(time.Since(started).Seconds())
	out.Expected = len(pairs)
	var times []time.Duration
	start := time.Now()
	err := parallel(len(pairs), out.Workers, func(i int) error {
		began := time.Now()
		q := &pairs[i]
		answer, err := q.a.Locate(e.ctx, q.b.ID(), spread)
		if err != nil {
			return err
		}
		mu.Lock()
		if answer.Positions > 1 {
			r.Fallbacks++
		}
		r.Calls += answer.Queried
		r.Rounds += answer.Rounds
		r.MaxCalls = max(r.MaxCalls, answer.Queried)
		if answer.Responded == 0 {
			r.NoLiveSeed++
		}
		if answer.Found == nil || !bytes.Equal(q.b.card.Signature, answer.Found.Signature) {
			out.Failed["unresolved"]++
			mu.Unlock()
			return nil
		}
		r.Found++
		mu.Unlock()
		// The controlled fixture grants an exact direction independently of discovery.
		if err := q.a.Trust(q.b.ID(), v.Peer{Card: *answer.Found, Allow: v.Permissions{Send: true, Share: true}}, false); err != nil {
			return err
		}
		if err := q.b.Trust(q.a.ID(), v.Peer{Card: q.a.card, Allow: v.Permissions{Receive: true, Import: true}}, false); err != nil {
			return err
		}
		err = q.chain(e.ctx, i, 0)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			out.Failed["delivery"]++
			return nil
		}
		out.Complete++
		times = append(times, time.Since(began))
		return nil
	})
	elapsed := time.Since(start).Seconds()
	out.Run = round(elapsed)
	out.Rate = round(float64(out.Complete) / elapsed)
	out.Latency = latency(times)
	if e.errors.Load() > 0 {
		return p.ErrOffline
	}
	return err
}
