package main

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

type faninStats struct {
	Senders       int   `json:"trusted_senders"`
	Active        int   `json:"active_senders"`
	EmptyPasses   int   `json:"empty_passes"`
	EmptyFetches  int   `json:"empty_fetches"`
	EmptyLatency  stats `json:"empty_latency"`
	FullFetches   int   `json:"nonempty_fetches"`
	Confirmations int   `json:"confirmations"`
}

type monitor struct {
	net                    *link.Transport
	fetches, confirmations int
}

func (m *monitor) Exchange(ctx context.Context, c p.Card, req p.Request) (p.Response, error) {
	// This measurement uses one poller and exactly one approved relay.
	switch req.Op {
	case "fetch":
		m.fetches++
	case "confirm":
		m.confirmations++
	}
	return m.net.Exchange(ctx, c, req)
}

// An idle contact needs no server or socket. Issue actual signed cards for
// every sender and queue one HPKE packet for each active sender using mTLS.
func (e *experiment) fanin(out *report, contacts, active int) error {
	start := time.Now()
	out.Mode = "shared_mailbox_tls"
	out.Agents = contacts + 1
	out.Workers = 1
	out.Expected = active
	st := &faninStats{Senders: contacts, Active: active, EmptyPasses: 100}
	out.Fanin = st
	r, err := e.open(true)
	if err != nil {
		return err
	}
	b, err := e.open(false)
	if err != nil {
		return err
	}
	tr, err := link.New(b.db.Identity(), link.Loopback)
	if err != nil {
		return err
	}
	m := &monitor{net: tr}
	b.Vault, err = v.New(b.db, v.Options{Transport: m})
	if err != nil {
		return err
	}
	if err := b.Trust(r.ID(), v.Peer{Card: r.card, Allow: v.Permissions{Relay: true}}, false); err != nil {
		return err
	}
	var senders []*p.Identity
	for i := range contacts {
		if e.ctx.Err() != nil {
			return e.ctx.Err()
		}
		key := make([]byte, 32)
		rand.Read(key)
		a, err := p.NewIdentity(key)
		clear(key)
		if err != nil {
			return err
		}
		c, err := a.Card(nil, 1, time.Now())
		if err != nil {
			return err
		}
		if err := b.Trust(a.ID, v.Peer{Card: c, Allow: v.Permissions{Receive: true}, Via: []string{r.ID()}}, false); err != nil {
			return err
		}
		if i < active {
			senders = append(senders, a)
			// Each signed, one-block packet needs just over 8 KiB of lane quota.
			if err := r.SetLane(v.Lane{From: a.ID, To: b.ID(), Until: time.Now().Unix() + 86400, Items: 2, Bytes: 18 << 10}); err != nil {
				return err
			}
		}
	}
	out.Setup = round(time.Since(start).Seconds())
	empty := make([]time.Duration, st.EmptyPasses)
	for i := range empty {
		then := time.Now()
		s, err := b.Sync(e.ctx, 64)
		empty[i] = time.Since(then)
		if err != nil {
			return err
		}
		if s.Failures != 0 || s.Received != 0 || s.Mailboxes != 1 {
			return mismatch
		}
	}
	st.EmptyLatency = latency(empty)
	st.EmptyFetches = m.fetches
	if st.EmptyFetches != st.EmptyPasses {
		return mismatch
	}
	type submission struct {
		network *link.Transport
		packet  p.Packet
	}
	posted := make([]submission, 0, active)
	for _, a := range senders {
		src, err := link.New(a, link.Loopback)
		if err != nil {
			return err
		}
		packet, err := a.Seal(b.card, p.Content{Text: "synthetic mailbox evidence"}, 3600, time.Now())
		if err != nil {
			return err
		}
		rep, err := src.Exchange(e.ctx, r.card, p.Request{Op: "put", Packet: &packet})
		if err != nil {
			return err
		}
		if rep.Error != "" || !rep.Stored {
			return mismatch
		}
		posted = append(posted, submission{src, packet})
	}
	start = time.Now()
	var times []time.Duration
	for out.Complete < active {
		then := time.Now()
		pass, err := b.Sync(e.ctx, 64)
		times = append(times, time.Since(then))
		if err != nil {
			return err
		}
		if pass.Received < 1 || pass.Failures != 0 || pass.Duplicates != 0 {
			return mismatch
		}
		out.Complete += pass.Received
	}
	seconds := time.Since(start).Seconds()
	out.Run = round(seconds)
	out.Rate = round(float64(out.Complete) / seconds)
	out.Latency = latency(times)
	st.FullFetches = m.fetches - st.EmptyFetches
	st.Confirmations = m.confirmations
	if st.FullFetches != (active+p.MaxPage-1)/p.MaxPage || st.Confirmations != active {
		return mismatch
	}
	for _, m := range posted {
		rep, err := m.network.Exchange(e.ctx, r.card, p.Request{Op: "check", Peer: b.ID(), ID: m.packet.ID()})
		if err != nil {
			return err
		}
		if rep.Receipt == nil || rep.Receipt.Verify(m.packet.ID(), m.packet.Header, time.Now().Unix()) != nil {
			return mismatch
		}
	}
	return nil
}
