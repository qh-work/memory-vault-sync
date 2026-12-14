package vault

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

type Post struct {
	Request  string   `json:"request"`
	To       string   `json:"to"`
	Text     string   `json:"text,omitempty"`
	Memories []string `json:"memories,omitempty"`
	TTL      int64    `json:"ttl,omitempty"`
	ReplyTo  string   `json:"reply_to,omitempty"`
	Work     *p.Work  `json:"work,omitempty"`
	Terms    string   `json:"terms_sha256,omitempty"`
}
type Progress struct {
	Ref       string     `json:"-"` // returned only to the local sender of a request
	ID        string     `json:"id"`
	To        string     `json:"to"`
	State     string     `json:"state"`
	Attempts  int        `json:"attempts"`
	Next      int64      `json:"next,omitempty"`
	Expires   int64      `json:"expires"`
	Copies    []string   `json:"copies,omitempty"`
	Receipt   *p.Receipt `json:"receipt,omitempty"`
	LastError string     `json:"last_error,omitempty"`
}
type route struct {
	ID    string
	Epoch uint64
}
type job struct {
	Progress
	Seq    uint64
	Epoch  uint64
	Routes []route
	Shares []string
	Packet *p.Packet
	Guard  *workGuard `json:",omitempty"`
}

func (j job) dueKey() string { return s.Number(uint64(j.Next)) + s.Number(j.Seq) }

// Send is always local. The exact signed packet, schedule and idempotency
// result are committed before the caller sees a message ID.
func (v *Vault) Send(post Post) (Progress, error) {
	return v.send(post, nil)
}

// A signed answer uses the same request-key namespace as ordinary sends.
// Bind the original host input, never a randomized signature or a relative TTL.
func (v *Vault) send(post Post, answer *AnswerArgs) (Progress, error) {
	if !p.ValidID(post.To) || len(post.Memories) > p.MaxAttachments {
		return Progress{}, p.ErrInvalid
	}
	if post.Text != "" {
		if err := p.Text(post.Text, p.MaxMessageBytes); err != nil {
			return Progress{}, err
		}
	}
	if post.Work == nil || post.Work.Kind != "agree" {
		if post.Terms != "" {
			return Progress{}, p.ErrInvalid
		}
	} else if !p.ValidID(post.Terms) {
		return Progress{}, p.ErrInvalid
	}
	var input any = post
	if answer != nil {
		input = *answer
	}
	var progress Progress
	err := v.db.Update(func(tx *s.Tx) error {
		id, err := once(tx, "send", post.Request, input, func() (string, error) {
			now := v.now()
			c, err := active(tx, post.To, now.Unix())
			if err != nil {
				return "", err
			}
			if !c.Allow.Send || len(post.Memories) > 0 && !c.Allow.Share {
				return "", p.ErrAuth
			}
			if post.ReplyTo != "" && post.Work == nil {
				ref, err := s.MustGet[savedMessage](tx, "seen", tx.Blind("seen", post.ReplyTo))
				if err != nil {
					return "", err
				}
				if ref.Receipt.From != post.To {
					return "", p.ErrAuth
				}
			}
			body := p.Content{Text: post.Text, ReplyTo: post.ReplyTo, Work: post.Work}
			for _, id := range post.Memories {
				r, err := record(tx, id)
				if err != nil {
					return "", err
				}
				if r.Author != v.ID() {
					return "", p.ErrAuth
				}
				body.Records = append(body.Records, r)
			}
			ttl := post.TTL
			if ttl == 0 {
				ttl = 86400
			}
			if post.Work != nil {
				if answer == nil {
					if err := body.CheckWork(); err != nil {
						return "", err
					}
				}
				if err := prepareWork(tx, c, post, answer, now.Unix(), &ttl); err != nil {
					return "", err
				}
				if answer != nil {
					body.Answer, err = v.self.SignAnswer(answer.claim(v.ID()), now.Unix())
					if err != nil {
						return "", err
					}
				}
			}
			packet, err := v.self.Seal(c.Card, body, ttl, now)
			if err != nil {
				return "", err
			}
			id := packet.ID()
			j := job{Progress: Progress{ID: id, To: post.To, State: "queued", Next: now.Unix(), Expires: packet.Expires}, Epoch: c.Epoch, Packet: &packet}
			if post.Work != nil {
				j.Guard, err = trackWork(tx, c, body, id, packet.Expires, now.Unix(), true)
				if err != nil {
					return "", err
				}
			}
			// Revoking one intermediary does not disable a valid direct path
			// or unrelated relays. Freeze only the currently authorized subset.
			epochs := make(map[string]uint64, len(c.Via))
			pool := make([]string, 0, len(c.Via))
			for _, via := range c.Via {
				r, err := active(tx, via, now.Unix())
				if err == p.ErrAuth || err == p.ErrExpired {
					continue
				}
				if err != nil {
					return "", err
				}
				if r.Allow.Relay {
					pool = append(pool, via)
					epochs[via] = r.Epoch
				}
			}
			for _, via := range placement(id, pool, c.Replicas) {
				j.Routes = append(j.Routes, route{via, epochs[via]})
			}
			if len(c.Card.Endpoints) == 0 && len(j.Routes) == 0 {
				return "", p.ErrMissing
			}
			if err := tx.Adjust("pending", 1, 32768); err != nil {
				return "", err
			}
			if err := tx.Adjust("pendingBytes", int64(len(packet.Cipher)+p.SignatureSize), 256<<20); err != nil {
				return "", err
			}
			j.Seq, err = tx.Next("outbox")
			if err != nil {
				return "", err
			}
			j.Shares = slices.Clone(post.Memories)
			for _, record := range j.Shares {
				if err := s.Put(tx, "shares", memoryKey(tx, record)+s.Number(j.Seq), j.ID); err != nil {
					return "", err
				}
			}
			if err := s.Put(tx, "perPeer", queuePrefix(tx, j.To)+j.dueKey(), id); err != nil {
				return "", err
			}
			if err := refreshHead(tx, j.To, now.Unix(), false); err != nil {
				return "", err
			}
			return id, s.Put(tx, "outbox", tx.Blind("outbox", id), j)
		})
		if err != nil {
			return err
		}
		j, err := loadJob(tx, id)
		if err != nil {
			return err
		}
		progress = j.Progress
		if j.Guard != nil && j.Guard.Kind == "request" {
			progress.Ref = requestRef(tx, j.ID)
		}
		return nil
	})
	if err != nil {
		return Progress{}, err
	}
	return progress, nil
}
func loadJob(tx *s.Tx, id string) (job, error) {
	if !p.ValidID(id) {
		return job{}, p.ErrInvalid
	}
	return s.MustGet[job](tx, "outbox", tx.Blind("outbox", id))
}
func (v *Vault) Progress(id string) (Progress, error) {
	var j job
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		j, err = loadJob(tx, id)
		return err
	})
	return j.Progress, err
}

func (v *Vault) Retry(ctx context.Context, id string) (Progress, error) {
	if !v.syncing.TryLock() {
		return Progress{}, p.ErrBusy
	}
	defer v.syncing.Unlock()
	return v.attempt(ctx, id)
}

func (v *Vault) attempt(ctx context.Context, id string) (Progress, error) {
	v.policy.RLock()
	defer v.policy.RUnlock()
	var j job
	var dest contact
	var via []p.Card
	var blocked bool
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		j, err = loadJob(tx, id)
		if err != nil {
			return err
		}
		if j.Packet == nil {
			return nil
		}
		now := v.now().Unix()
		if err := clockOK(tx, now); err != nil {
			return err
		}
		dest, err = active(tx, j.To, now)
		if err != nil {
			if !errors.Is(err, p.ErrAuth) && !errors.Is(err, p.ErrExpired) {
				return err
			}
			blocked = true
			return nil
		}
		if !dest.Allow.Send || dest.Epoch != j.Epoch {
			blocked = true
			return nil
		}
		if j.Guard != nil && !j.Guard.mayRetry(tx, dest, now) {
			blocked = true
			return nil
		}
		// A backward clock correction can make a queued answer premature.
		// Keep the exact packet pending until its signed time is current.
		if j.Guard != nil && j.Guard.AnswerAsOf > now {
			return p.ErrExpired
		}
		for _, r := range j.Routes {
			c, err := active(tx, r.ID, now)
			if err != nil {
				if !errors.Is(err, p.ErrAuth) && !errors.Is(err, p.ErrExpired) {
					return err
				}
				continue
			}
			if c.Allow.Relay && c.Epoch == r.Epoch {
				via = append(via, c.Card)
			}
		}
		return nil
	})
	if err != nil {
		return Progress{}, err
	}
	if j.Packet == nil {
		return j.Progress, nil
	}
	oldKey := j.dueKey()
	terminal := true
	switch {
	case j.Expires <= v.now().Unix():
		j.State = "expired_unconfirmed"
	case blocked:
		j.State = "blocked"
	default:
		if v.network == nil {
			return Progress{}, p.ErrOffline
		}
		j.Attempts++
		err := v.transmit(ctx, &j, dest.Card, via)
		j.LastError = p.Code(err)
		if j.Receipt != nil {
			j.State = "saved"
		} else {
			terminal = false
			if len(j.Copies) > 0 {
				j.State = "stored"
			} else {
				j.State = "queued"
			}
			// Persist capped exponential backoff, with a stable per-packet stagger.
			backoff := int64(1) << min(j.Attempts-1, 8)
			salt := sha256.Sum256([]byte(j.ID))
			jitter := int64(salt[0]) * (backoff / 4) / 256
			j.Next = min(j.Expires, v.now().Unix()+backoff+jitter)
		}
	}
	return v.commitAttempt(j, oldKey, terminal)
}

func (v *Vault) commitAttempt(j job, oldKey string, terminal bool) (Progress, error) {
	err := v.db.Update(func(tx *s.Tx) error {
		if err := tx.Delete("perPeer", queuePrefix(tx, j.To)+oldKey); err != nil {
			return err
		}
		if terminal {
			if err := tx.Adjust("pending", -1, 0); err != nil {
				return err
			}
			if err := tx.Adjust("pendingBytes", -int64(len(j.Packet.Cipher)+p.SignatureSize), 0); err != nil {
				return err
			}
			for _, record := range j.Shares {
				if err := tx.Delete("shares", memoryKey(tx, record)+s.Number(j.Seq)); err != nil {
					return err
				}
			}
			j.Shares = nil
			j.Packet = nil
			j.Next = 0
			j.Routes = nil
		} else if err := s.Put(tx, "perPeer", queuePrefix(tx, j.To)+j.dueKey(), j.ID); err != nil {
			return err
		}
		if err := refreshHead(tx, j.To, v.now().Unix(), true); err != nil {
			return err
		}
		return s.Put(tx, "outbox", tx.Blind("outbox", j.ID), j)
	})
	if err != nil {
		return Progress{}, err
	}
	return j.Progress, nil
}

// A nil transport error only proves the hop answered. Each receipt must match
// the recipient, sender, signed packet digest and original delivery window.
func (v *Vault) transmit(ctx context.Context, j *job, dest p.Card, via []p.Card) error {
	try := func(peer p.Card, req p.Request) (p.Response, error) {
		call, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		r, err := v.exchange(call, peer, req)
		if err != nil {
			return p.Response{}, err
		}
		if r.Receipt != nil {
			if err := r.Receipt.Verify(j.ID, j.Packet.Header, v.now().Unix()); err != nil {
				return p.Response{}, err
			}
			j.Receipt = r.Receipt
		}
		return r, nil
	}
	var last error = p.ErrOffline
	if len(dest.Endpoints) > 0 {
		_, err := try(dest, p.Request{Op: "deliver", Packet: j.Packet})
		if j.Receipt != nil {
			return nil
		}
		if err == nil {
			err = p.ErrInvalid
		}
		if errors.Is(err, p.ErrAuth) || errors.Is(err, p.ErrInvalid) {
			return err
		}
		last = err
	}
	for _, relay := range via {
		if ctx.Err() != nil {
			break
		}
		idx := slices.Index(j.Copies, relay.ID)
		var response p.Response
		var err error
		if idx >= 0 {
			response, err = try(relay, p.Request{Op: "check", Peer: j.To, ID: j.ID})
			if missing(err) {
				j.Copies = slices.Delete(j.Copies, idx, idx+1)
				idx = -1
			}
		}
		if idx < 0 {
			response, err = try(relay, p.Request{Op: "put", Packet: j.Packet})
		}
		if j.Receipt != nil {
			return nil
		}
		if err != nil {
			last = err
			continue
		}
		if !response.Stored {
			last = p.ErrInvalid
			continue
		}
		if idx < 0 {
			j.Copies = append(j.Copies, relay.ID)
		}
		last = nil
	}
	return last
}
