// Command measure exercises synthetic full paths, never a user's state.
// Each endpoint owns its own identity, transaction log and loopback listener.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

type endpoint struct {
	*v.Vault
	db          *s.DB
	card        p.Card
	stop        context.CancelFunc
	done        chan struct{}
	lookupDelay atomic.Int64
}
type experiment struct {
	dir     string
	ctx     context.Context
	cancel  context.CancelFunc
	servers sync.WaitGroup
	nodes   []*endpoint
	errors  atomic.Int64
}

func (e *experiment) close() {
	e.cancel()
	e.servers.Wait()
	for _, n := range e.nodes {
		n.db.Close()
	}
	os.RemoveAll(e.dir)
}
func (e *experiment) open(listen bool) (*endpoint, error) { return e.create(listen, false) }
func (e *experiment) create(listen, router bool) (*endpoint, error) {
	file := filepath.Join(e.dir, fmt.Sprintf("%d.db", len(e.nodes)))
	key := make([]byte, 32)
	rand.Read(key)
	db, err := s.Open(file, key, true)
	clear(key)
	if err != nil {
		return nil, err
	}
	n := &endpoint{db: db}
	e.nodes = append(e.nodes, n)
	network, err := link.New(db.Identity(), link.Loopback)
	if err != nil {
		return nil, err
	}
	cfg := v.Options{Transport: network, OpenRouting: router}
	if router {
		cfg.DirectoryLimit = 4096
	}
	n.Vault, err = v.New(db, cfg)
	if err != nil {
		return nil, err
	}
	var addresses []string
	if listen {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		addresses = []string{l.Addr().String()}
		ctx, stop := context.WithCancel(e.ctx)
		n.stop = stop
		n.done = make(chan struct{})
		e.servers.Go(func() {
			defer close(n.done)
			// Faults are injected only after the join and publication phases.
			// The TLS listener still authenticates and reads the full request.
			handle := func(peer string, req p.Request) (p.Response, error) {
				if d := time.Duration(n.lookupDelay.Load()); d != 0 && req.Op == "find" {
					select {
					case <-ctx.Done():
						return p.Response{}, p.ErrOffline
					case <-time.After(d):
					}
				}
				return n.Handle(peer, req)
			}
			if err := network.Serve(ctx, l, handle); err != nil {
				e.errors.Add(1)
			}
		})
	}
	n.card, err = n.Card(addresses)
	return n, err
}
func (e *experiment) size() int64 {
	var n int64
	files, _ := os.ReadDir(e.dir)
	for _, file := range files {
		info, err := file.Info()
		if err == nil {
			n += info.Size()
		}
	}
	return n
}

type stats struct {
	Samples int     `json:"samples"`
	P50     float64 `json:"p50_ms"`
	P95     float64 `json:"p95_ms"`
	P99     float64 `json:"p99_ms"`
}

func round(x float64) float64 { return math.Round(x*1000) / 1000 }
func latency(times []time.Duration) stats {
	if len(times) == 0 {
		return stats{}
	}
	slices.Sort(times)
	pct := func(n int) float64 { return round(float64(times[(n*len(times)+99)/100-1]) / float64(time.Millisecond)) }
	return stats{len(times), pct(50), pct(95), pct(99)}
}

type report struct {
	Fanin        *faninStats    `json:"fanin,omitempty"`
	Routing      *routeStats    `json:"routing,omitempty"`
	Scope        string         `json:"scope"`
	Version      string         `json:"version"`
	Runtime      string         `json:"runtime"`
	Procs        int            `json:"gomaxprocs"`
	Mode         string         `json:"mode"`
	Agents       int            `json:"agents"`
	RelayEntries []int64        `json:"relay_entries,omitempty"`
	Workers      int            `json:"workers"`
	Setup        float64        `json:"setup_seconds"`
	Run          float64        `json:"run_seconds"`
	Expected     int            `json:"expected"`
	Complete     int            `json:"complete"`
	Failed       map[string]int `json:"failures"`
	Rate         float64        `json:"complete_per_second"`
	Latency      stats          `json:"latency"`
	Hot          stats          `json:"hot_query,omitzero"`
	Rare         stats          `json:"rare_query,omitzero"`
	FileBytes    int64          `json:"database_file_bytes"`
}
type pair struct {
	a, b  *endpoint
	after uint64
}

func (e *experiment) connect(relays []*endpoint) (*pair, error) {
	a, err := e.open(true)
	if err != nil {
		return nil, err
	}
	// A disconnected recipient dials only outbound to its approved mailboxes.
	b, err := e.open(len(relays) == 0)
	if err != nil {
		return nil, err
	}
	var via []string
	for _, r := range relays {
		for _, agent := range []*endpoint{a, b} {
			if err := agent.Trust(r.ID(), v.Peer{Card: r.card, Allow: v.Permissions{Relay: true}}, false); err != nil {
				return nil, err
			}
		}
		if err := r.SetLane(v.Lane{From: a.ID(), To: b.ID(), Until: time.Now().Unix() + 172800, Items: 8192, Bytes: 64 << 20}); err != nil {
			return nil, err
		}
		via = append(via, r.ID())
	}
	if err := a.Trust(b.ID(), v.Peer{Card: b.card, Allow: v.Permissions{Send: true, Share: true}, Via: via}, false); err != nil {
		return nil, err
	}
	if err := b.Trust(a.ID(), v.Peer{Card: a.card, Allow: v.Permissions{Receive: true, Import: true}, Via: via}, false); err != nil {
		return nil, err
	}
	return &pair{a: a, b: b}, nil
}

var mismatch = errors.New("incomplete")

func (q *pair) chain(ctx context.Context, n, relays int) error {
	keyword := fmt.Sprintf("specimen%08d", n)
	id, err := q.a.Remember(v.Note{Request: "note-" + keyword, Kind: "fact", Text: "合成记忆 " + keyword})
	if err != nil {
		return err
	}
	msg, err := q.a.Send(v.Post{Request: "post-" + keyword, To: q.b.ID(), Memories: []string{id}})
	if err != nil {
		return err
	}
	progress, err := q.a.Retry(ctx, msg.ID)
	if err != nil {
		return err
	}
	if relays != 0 {
		if progress.State != "stored" || len(progress.Copies) != min(2, relays) {
			return mismatch
		}
		received := 0
		for range 3 {
			r, err := q.b.Sync(ctx, 8)
			if err != nil {
				return err
			}
			if r.Failures != 0 {
				return mismatch
			}
			received += r.Received
			if received > 0 {
				break
			}
		}
		if received != 1 {
			return mismatch
		}
		progress, err = q.a.Retry(ctx, msg.ID)
		if err != nil {
			return err
		}
	}
	if progress.State != "saved" || progress.Receipt == nil {
		return mismatch
	}
	batch, err := q.b.Receive(q.after, 1)
	if err != nil {
		return err
	}
	if len(batch) != 1 || batch[0].ID != msg.ID {
		return mismatch
	}
	q.after = batch[0].Seq
	if err := q.b.Accept(msg.ID, []string{id}); err != nil {
		return err
	}
	hits, err := q.b.Recall(keyword, 1)
	if err != nil {
		return err
	}
	if hits.NetworkAccessed || len(hits.Hits) != 1 || hits.Hits[0].Record.ID != id {
		return mismatch
	}
	return q.b.Consume(msg.ID)
}
func (e *experiment) traffic(out *report, relays, rounds int) error {
	start := time.Now()
	out.Mode = "direct_tls"
	routers := make([]*endpoint, relays)
	if relays != 0 {
		out.Mode = "mailbox_tls"
	}
	for i := range routers {
		r, err := e.open(true)
		if err != nil {
			return err
		}
		routers[i] = r
	}
	pairs := make([]*pair, out.Agents/2)
	for i := range pairs {
		q, err := e.connect(routers)
		if err != nil {
			return err
		}
		pairs[i] = q
	}
	out.Setup = round(time.Since(start).Seconds())
	out.Expected = len(pairs) * rounds
	work := make(chan *pair, len(pairs))
	for _, q := range pairs {
		work <- q
	}
	close(work)
	times := make([]time.Duration, 0, out.Expected)
	var wg sync.WaitGroup
	var mu sync.Mutex
	start = time.Now()
	for range out.Workers {
		wg.Go(func() {
			for q := range work {
				for n := range rounds {
					then := time.Now()
					err := q.chain(e.ctx, n, relays)
					took := time.Since(then)
					mu.Lock()
					if err != nil {
						code := p.Code(err)
						if errors.Is(err, mismatch) {
							code = "incomplete"
						}
						out.Failed[code]++
					} else {
						out.Complete++
						times = append(times, took)
					}
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	out.Run = round(elapsed)
	out.Rate = round(float64(out.Complete) / elapsed)
	out.Latency = latency(times)
	for _, r := range routers {
		st, err := r.Status()
		if err != nil {
			return err
		}
		out.RelayEntries = append(out.RelayEntries, st.RelayEntries)
	}
	if e.errors.Load() != 0 {
		return p.ErrOffline
	}
	return nil
}
func (e *experiment) memory(out *report, count int) error {
	out.Mode = "fsynced_memory"
	out.Agents, out.Workers = 1, 1
	n, err := e.open(false)
	if err != nil {
		return err
	}
	out.Expected = count
	var times, hot, rare []time.Duration
	start := time.Now()
	for i := range count {
		then := time.Now()
		_, err := n.Remember(v.Note{Request: fmt.Sprintf("record-%09d", i), Kind: "fact",
			Text: fmt.Sprintf("common synthetic evidence number%d 本地记忆", i)})
		if err != nil {
			return err
		}
		times = append(times, time.Since(then))
		out.Complete++
	}
	elapsed := time.Since(start).Seconds()
	out.Run = round(elapsed)
	out.Rate = round(float64(count) / elapsed)
	for i := range 200 {
		for _, q := range []string{"common", fmt.Sprintf("number%d", i*997%count)} {
			then := time.Now()
			r, err := n.Recall(q, 6)
			took := time.Since(then)
			if err != nil {
				return err
			}
			if r.NetworkAccessed || r.Postings > 96 || len(r.Hits) == 0 {
				return mismatch
			}
			if q == "common" {
				hot = append(hot, took)
			} else {
				rare = append(rare, took)
			}
		}
	}
	out.Latency = latency(times)
	out.Hot = latency(hot)
	out.Rare = latency(rare)
	return nil
}
func run(out *report, records, rounds, relays, routers, drop, entrances, copies, contacts, spread int, lag time.Duration, silent bool) error {
	dir, err := os.MkdirTemp("", "vault-scale-")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	e := &experiment{dir: dir, ctx: ctx, cancel: cancel}
	defer e.close()
	if contacts > 0 {
		err = e.fanin(out, contacts, rounds)
	} else if routers > 0 {
		err = e.overlay(out, routers, drop, entrances, copies, spread, lag, silent)
	} else if records > 0 {
		err = e.memory(out, records)
	} else {
		err = e.traffic(out, relays, rounds)
	}
	out.FileBytes = e.size()
	return err
}
func main() {
	lag := flag.Duration("lag", 0, "delay each authenticated directory lookup response after publication")
	silent := flag.Bool("silent", false, "make selected routers miss the lookup timeout instead of closing their ports")
	spread := flag.Int("spread", 1, "number of distinct XOR targets for publication and lookup")
	contacts := flag.Int("contacts", 0, "shared mailbox test with N trusted senders and -rounds active senders")
	entrances := flag.Int("seeds", 3, "independent bootstrap peers on each side")
	copies := flag.Int("copies", 3, "requested copies of the public contact card")
	routers := flag.Int("routers", 0, "test incremental routing, disjoint seeds and verified delivery")
	drop := flag.Int("drop", 0, "percentage of routing listeners stopped after publication")
	agents := flag.Int("agents", 20, "even number of synthetic endpoints")
	rounds := flag.Int("rounds", 3, "messages per pair")
	relays := flag.Int("relays", 0, "use outbound-only recipients and one to four mailboxes")
	workers := flag.Int("workers", 4, "concurrent chains")
	records := flag.Int("records", 0, "local index exercise instead of traffic")
	flag.Parse()
	if *lag < 0 || *lag > time.Second || (*lag > 0 || *silent) && *routers == 0 || *silent && *drop == 0 || *spread < 1 || *spread > min(*copies, 3) || *contacts != 0 && (*contacts < *rounds || *contacts > 200000 || *relays != 0 || *routers != 0 || *records != 0) || *copies < 1 || *copies > 8 || *entrances < 1 || *entrances > 8 || *routers != 0 && (*routers < 2*(*entrances) || *routers < 8 || *routers > 2048 || *records != 0 || *relays != 0) || *drop < 0 || *drop > 60 || *agents < 2 || *agents > 2048 || *agents%2 != 0 || *workers < 1 || *workers > 64 || *records < 0 || *records > 200000 ||
		*rounds < 1 || *rounds > 4096 || *relays < 0 || *relays > 4 || (*agents/2)*(*rounds) > 100000 {
		fmt.Fprintln(os.Stderr, "invalid measurement parameters")
		os.Exit(2)
	}
	out := report{Scope: "single_host_synthetic", Version: p.Version, Runtime: runtime.Version() + "/" + runtime.GOOS + "/" + runtime.GOARCH,
		Procs: runtime.GOMAXPROCS(0), Agents: *agents, Workers: min(*workers, *agents/2), Failed: map[string]int{}}
	err := run(&out, *records, *rounds, *relays, *routers, *drop, *entrances, *copies, *contacts, *spread, *lag, *silent)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err != nil {
		out.Failed[p.Code(err)]++
	}
	if enc.Encode(out) != nil || err != nil || out.Complete != out.Expected {
		os.Exit(1)
	}
}
