package vault

import (
	"bytes"
	"context"
	"encoding/hex"
	"math/bits"
	"slices"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/overlay"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

const (
	bucketSize = overlay.BucketSize
	fanout     = overlay.Parallel
)

// Distance buckets group IDs by the number of shared leading bits.
// The sentinel 256 denotes self and is never used as a routing key.
func bucket(a, b string) int {
	left, _ := hex.DecodeString(a)
	right, _ := hex.DecodeString(b)
	for i, x := range left {
		if x != right[i] {
			return i*8 + bits.LeadingZeros8(x^right[i])
		}
	}
	return 256
}
func routerKey(tx *s.Tx, self, id string) string {
	return string([]byte{byte(bucket(self, id))}) + tx.Blind("router", id)
}
func indexRouter(tx *s.Tx, self string, c contact) error {
	k := routerKey(tx, self, c.Card.ID)
	if len(tx.Keys("routers", k[:1], "", bucketSize)) == bucketSize {
		return p.ErrCapacity
	}
	return s.Put(tx, "routers", k, c.Card.ID)
}

func (v *Vault) neighbours(tx *s.Tx, target string, public bool) ([]p.Card, error) {
	var out []p.Card
	now := v.now().Unix()
	// The target's bucket contains all candidates closer than our own prefix.
	// Bound even a degenerate table to 256 buckets of at most eight entries.
	var groups [256]bool
	tx.Groups("routers", &groups)
	if v.openRouting {
		tx.Groups("learned", &groups)
	}
	start := bucket(v.ID(), target)
	visit := func(i int) error {
		if !groups[i] {
			return nil
		}
		prefix := string([]byte{byte(i)})
		if v.openRouting {
			for _, k := range tx.Keys("learned", prefix, "", bucketSize) {
				c, err := s.MustGet[p.Card](tx, "learned", k)
				if err != nil {
					return err
				}
				if c.Expires > now {
					out = append(out, c)
				}
			}
		}
		for _, k := range tx.Keys("routers", prefix, "", bucketSize) {
			id, err := s.MustGet[string](tx, "routers", k)
			if err != nil {
				return err
			}
			c, err := s.MustGet[contact](tx, "contacts", contactKey(tx, id))
			if err != nil {
				return err
			}
			if c.Revoked || !c.Allow.Router || public && !c.Allow.Introduce || c.Card.Expires <= now || len(c.Card.Endpoints) == 0 {
				continue
			}
			out = append(out, c.Card)
		}
		return nil
	}
	if start < 256 {
		if err := visit(start); err != nil {
			return nil, err
		}
	}
	for i := 255; i >= 0 && len(out) < bucketSize; i-- {
		if i == start {
			continue
		}
		if err := visit(i); err != nil {
			return nil, err
		}
	}
	overlay.Sort(out, target)
	return out[:min(len(out), bucketSize)], nil
}

func (v *Vault) publish(peer string, c p.Card) error {
	if v.directoryLimit == 0 || peer != c.ID {
		return p.ErrAuth
	}
	now := v.now().Unix()
	if err := c.Verify(now); err != nil {
		return err
	}
	return v.db.Update(func(tx *s.Tx) error {
		if err := clockOK(tx, now); err != nil {
			return err
		}
		key := tx.Blind("directory", peer)
		prev, ok, err := s.Get[p.Card](tx, "directory", key)
		if err != nil {
			return err
		}
		if ok {
			if err := c.Replaces(prev); err != nil {
				return err
			}
			if c.Revision == prev.Revision {
				return nil
			}
			if err := tx.Delete("expiry", expiry{"directory", peer, prev.Expires}.key(tx)); err != nil {
				return err
			}
		} else if err := tx.Adjust("directory", 1, v.directoryLimit); err != nil {
			return err
		}
		if err := schedule(tx, expiry{"directory", peer, c.Expires}); err != nil {
			return err
		}
		return s.Put(tx, "directory", key, c)
	})
}
func expireCard(tx *s.Tx, e expiry) error {
	key := tx.Blind("directory", e.ID)
	c, err := s.MustGet[p.Card](tx, "directory", key)
	if err != nil {
		return err
	}
	if c.Expires != e.At {
		return p.ErrCorrupt
	}
	if err := tx.Adjust("directory", -1, 0); err != nil {
		return err
	}
	return tx.Delete("directory", key)
}

func (v *Vault) find(id string) (p.Response, error) { return v.findAt(id, 0) }
func (v *Vault) findAt(id string, position int) (p.Response, error) {
	if v.directoryLimit == 0 {
		return p.Response{}, p.ErrAuth
	}
	var reply p.Response
	err := v.db.View(func(tx *s.Tx) error {
		now := v.now().Unix()
		if err := clockOK(tx, now); err != nil {
			return err
		}
		c, ok, err := s.Get[p.Card](tx, "directory", tx.Blind("directory", id))
		if err != nil {
			return err
		}
		if ok && c.Expires > now {
			reply.Found = &c
		}
		reply.Closer, err = v.neighbours(tx, overlay.Position(id, position), true)
		return err
	})
	return reply, err
}

type Lookup struct {
	Positions  int     `json:"positions"`
	Learned    int     `json:"learned,omitzero"`
	Admitted   int     `json:"admitted,omitzero"`
	Rounds     int     `json:"rounds"`
	Found      *p.Card `json:"found,omitempty"`
	Queried    int     `json:"queried"`
	Responded  int     `json:"responded"`
	Published  int     `json:"published"`
	Incomplete bool    `json:"incomplete"`
}

// Locate first tries the identity's ordinary XOR position. Alternative
// positions are queried only on a miss. No result adds permissions.
func (v *Vault) Locate(ctx context.Context, id string, spread int) (Lookup, error) {
	return v.routes(ctx, id, 0, spread, false)
}

func (v *Vault) Announce(ctx context.Context, copies, spread int) (Lookup, error) {
	if copies < 1 || copies > bucketSize || copies < spread {
		return Lookup{}, p.ErrInvalid
	}
	return v.routes(ctx, v.ID(), copies, spread, false)
}

func (v *Vault) routes(parent context.Context, id string, copies, spread int, join bool) (Lookup, error) {
	if !p.ValidID(id) || spread < 1 || spread > overlay.MaxSpread || copies > 0 && id != v.ID() {
		return Lookup{}, p.ErrInvalid
	}
	v.policy.RLock()
	defer v.policy.RUnlock()
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	confirmed := map[string]bool{}
	var total Lookup
	for i := range spread {
		if ctx.Err() != nil {
			total.Incomplete = true
			break
		}
		count := (copies - total.Published + spread - i - 1) / (spread - i)
		budget := overlay.PositionBudget(spread, i, total.Queried)
		call, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(spread-i))
		got, err := v.walk(call, id, count, join, i, budget, confirmed)
		stop()
		if err != nil {
			return Lookup{}, err
		}
		total.Positions++
		total.Learned += got.Learned
		total.Admitted += got.Admitted
		total.Rounds += got.Rounds
		total.Queried += got.Queried
		total.Responded += got.Responded
		total.Published += got.Published
		total.Incomplete = total.Incomplete || got.Incomplete
		if got.Found != nil && (total.Found == nil || got.Found.Revision > total.Found.Revision) {
			total.Found = got.Found
		}
		if copies == 0 && total.Found != nil {
			break
		}
	}
	total.Incomplete = total.Incomplete || total.Published < copies
	return total, nil
}

func (v *Vault) walk(ctx context.Context, id string, copies int, join bool, position, budget int, confirmed map[string]bool) (Lookup, error) {
	announce := copies > 0
	target := overlay.Position(id, position)
	var queue []p.Card
	var own p.Card
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		if announce || join {
			own, err = s.MustGet[p.Card](tx, "local", "card")
			if err != nil {
				return err
			}
			if err := own.Verify(v.now().Unix()); err != nil {
				return err
			}
		}
		queue, err = v.neighbours(tx, target, false)
		return err
	})
	if err != nil {
		return Lookup{}, err
	}
	if len(queue) == 0 {
		return Lookup{Incomplete: true}, p.ErrMissing
	}
	request := p.Request{Op: "find", ID: id, Position: position}
	if join {
		if !own.Router {
			return Lookup{}, p.ErrAuth
		}
		request = p.Request{Op: "join", Card: &own}
	}
	result := Lookup{}
	plan := overlay.NewBounded(v.ID(), target, queue, budget)
	searchCtx := ctx
	if announce {
		var stop context.CancelFunc
		deadline, _ := ctx.Deadline()
		searchCtx, stop = context.WithTimeout(ctx, time.Until(deadline)*3/4)
		defer stop()
	}
	err = v.probe(searchCtx, plan, request, func() bool { return !join && !announce && result.Found != nil }, func(probe probeResult) error {
		r := probe.reply
		if probe.err != nil || len(r.Closer) > bucketSize {
			result.Incomplete = true
			return nil
		}
		if join {
			if r.Router == nil || r.Router.ID != probe.card.ID || !r.Router.Router || r.Router.Replaces(probe.card) != nil {
				result.Incomplete = true
				return nil
			}
			learned, err := v.learn(*r.Router)
			if err != nil {
				result.Incomplete = true
				return nil
			}
			if learned {
				result.Learned++
			}
			if r.Admitted {
				result.Admitted++
			}
		}
		result.Responded++
		plan.Responded(probe.card)
		if c := r.Found; c != nil && c.ID == id && c.Verify(v.now().Unix()) == nil {
			if result.Found == nil || c.Revision > result.Found.Revision {
				result.Found = c
			} else if c.Revision == result.Found.Revision && c.Replaces(*result.Found) != nil {
				return p.ErrConflict
			}
		}
		for _, c := range r.Closer {
			if plan.Seen(c.ID) || len(c.Endpoints) == 0 || c.Verify(v.now().Unix()) != nil {
				continue
			}

			// A suggestion must not bypass a locally revoked or non-router contact.
			var denied bool
			err := v.db.View(func(tx *s.Tx) error {
				known, exists, err := s.Get[contact](tx, "contacts", contactKey(tx, c.ID))
				denied = exists && (known.Revoked || !known.Allow.Router || c.Replaces(known.Card) != nil)
				return err
			})
			if err != nil {
				return err
			}
			if !denied {
				plan.Offer(c)
			}
		}
		return nil
	})
	if err != nil {
		return Lookup{}, err
	}
	if searchCtx.Err() != nil {
		result.Incomplete = true
	}
	result.Queried, result.Rounds = plan.Queries, plan.Rounds
	if result.Responded < plan.Queries || plan.Exhausted || ctx.Err() != nil || result.Found == nil && !announce && !join {
		result.Incomplete = true
	}
	if join && result.Admitted == 0 {
		result.Incomplete = true
	}
	if announce {
		available := slices.DeleteFunc(slices.Clone(plan.Closest()), func(c p.Card) bool { return confirmed[c.ID] })
		// Count only slots that independently return our exact signed card.
		// A full or unavailable directory can be replaced within the live frontier.
		for len(available) > 0 && result.Published < copies && ctx.Err() == nil {
			n := min(fanout, copies-result.Published, len(available))
			delivered := make(chan string, n)
			for _, r := range available[:n] {
				go func() {
					_, err := v.exchange(ctx, r, p.Request{Op: "publish", Card: &own})
					if err != nil {
						delivered <- ""
						return
					}
					reply, err := v.exchange(ctx, r, p.Request{Op: "find", ID: own.ID})
					if err == nil && reply.Found != nil && reply.Found.Verify(v.now().Unix()) == nil && bytes.Equal(own.Signature, reply.Found.Signature) {
						delivered <- r.ID
					} else {
						delivered <- ""
					}
				}()
			}
			for range n {
				if rid := <-delivered; rid != "" {
					confirmed[rid] = true
					result.Published++
				}
			}
			available = available[n:]
		}
		result.Incomplete = result.Incomplete || result.Published < copies
	}
	return result, nil
}
