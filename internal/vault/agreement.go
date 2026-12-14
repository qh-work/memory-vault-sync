package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// An agreement is evidence about one immutable proposal and one counterpart.
// It grants no capability. It cannot update a note, invoke a tool, or establish
// agreement on another proposal, even if its text is identical.
type Agreement struct {
	ID         string `json:"id"`
	Proposer   string `json:"proposer"`
	Respondent string `json:"respondent"`
	Terms      string `json:"terms_sha256"`
	Expires    int64  `json:"expires"`
	State      string `json:"state"`
	Executable bool   `json:"executable"`
}

type proposal struct {
	Peer       string
	Epoch      uint64
	Generation string
	Here       bool
	Expires    int64
	Terms      string
	Response   string
	Choice     string
	Withdrawn  bool
}

type workGuard struct {
	Generation     string
	Target         string
	Kind           string
	QuestionSHA256 string `json:",omitempty"`
	AnswerAsOf     int64  `json:",omitzero"`
}

func generation(tx *s.Tx) (string, error) {
	g, _, err := s.Get[string](tx, "local", "work-generation")
	return g, err
}

func currentProposal(tx *s.Tx, id string, now int64) (proposal, error) {
	if !p.ValidID(id) {
		return proposal{}, p.ErrInvalid
	}
	if err := clockOK(tx, now); err != nil {
		return proposal{}, err
	}
	m, err := s.MustGet[proposal](tx, "proposals", tx.Blind("proposal", id))
	if err != nil {
		return proposal{}, err
	}
	if m.Expires <= now {
		return proposal{}, p.ErrExpired
	}
	current, err := generation(tx)
	if err != nil {
		return proposal{}, err
	}
	peer, err := active(tx, m.Peer, now)
	if err != nil {
		return proposal{}, err
	}
	if m.Generation != current || peer.Epoch != m.Epoch || !peer.Allow.Send || !peer.Allow.Receive {
		return proposal{}, p.ErrAuth
	}
	if peer.Pair != nil {
		if err := peer.checkPair(tx, now); err != nil {
			return proposal{}, err
		}
	}
	return m, nil
}

// A host accepting terms supplies the digest of the complete text it reviewed.
// A preview, a matching topic, and a transport receipt are all insufficient.
func prepareWork(tx *s.Tx, c contact, post Post, answer *AnswerArgs, now int64, ttl *int64) error {
	if err := clockOK(tx, now); err != nil {
		return err
	}
	if c.Pair != nil {
		if err := c.checkPair(tx, now); err != nil {
			return err
		}
	}
	if *ttl < 60 || *ttl > p.MaxTTL {
		return p.ErrInvalid
	}
	if post.ReplyTo == "" {
		return nil
	}
	if post.Work.Kind == "notice" {
		request, err := inboundRequest(tx, c, post.ReplyTo, now)
		if err != nil {
			return err
		}
		if answer != nil {
			if err := answer.checkRequest(tx, request, now); err != nil {
				return err
			}
			*ttl = answer.Expires - now
			return nil
		}
		*ttl = min(*ttl, request.Expires-now)
		if *ttl < 60 {
			return p.ErrExpired
		}
		return nil
	}
	m, err := currentProposal(tx, post.ReplyTo, now)
	if err != nil {
		return err
	}
	if c.Card.ID != m.Peer {
		return p.ErrAuth
	}
	if m.Withdrawn && post.Work.Kind != "withdraw" {
		return p.ErrConflict
	}
	if post.Work.Kind != "withdraw" {
		if m.Here {
			return p.ErrAuth
		}
		if m.Choice != "" {
			return p.ErrConflict
		}
		// A consumed proposal cannot be used to construct a new acceptance.
		seen, err := s.MustGet[savedMessage](tx, "seen", tx.Blind("seen", post.ReplyTo))
		if err != nil {
			return err
		}
		if seen.Seq == 0 || seen.Epoch != c.Epoch || seen.Receipt.From != post.To || seen.Expires != m.Expires {
			return p.ErrAuth
		}
		if post.Work.Kind == "agree" && post.Terms != m.Terms {
			return p.ErrConflict
		}
	}
	*ttl = min(*ttl, m.Expires-now)
	if *ttl < 60 {
		// A negative decision can still travel during the last minute.
		// The recipient always checks the original proposal's deadline.
		if post.Work.Kind == "withdraw" || post.Work.Kind == "decline" {
			*ttl = 60
			return nil
		}
		return p.ErrExpired
	}
	return nil
}

// trackWork runs in the same transaction as the outbox job or the admitted
// inbox row. No decision is inferred from the text or a receipt.
func trackWork(tx *s.Tx, c contact, body p.Content, id string, expires, now int64, here bool) (*workGuard, error) {
	gen, err := generation(tx)
	if err != nil {
		return nil, err
	}
	g := &workGuard{Generation: gen, Kind: body.Work.Kind, Target: body.ReplyTo}
	switch g.Kind {
	case "notice":
		if here && body.Answer != nil {
			g.AnswerAsOf = body.Answer.AsOf
		}
		if !here && body.ReplyTo != "" {
			return g, outgoingRequest(tx, c.Card.ID, body, gen, c.Epoch, expires, now)
		}
		return g, nil
	case "request":
		if here {
			g.QuestionSHA256 = p.Digest([]byte(body.Text))
		}
		return g, nil
	case "command":
		return g, nil
	case "proposal":
		if !c.Allow.Send || !c.Allow.Receive {
			return nil, p.ErrAuth
		}
		g.Target = id
		m := proposal{Peer: c.Card.ID, Epoch: c.Epoch, Here: here, Expires: expires, Generation: gen, Terms: p.Digest([]byte(body.Text))}
		if !here {
			_, stopped, err := s.Get[earlyVeto](tx, "earlyVeto", tx.Blind("earlyVeto", c.Card.ID+id))
			if err != nil {
				return nil, err
			}
			m.Withdrawn = stopped
		}
		if err := tx.Adjust("proposals", 1, 4096); err != nil {
			return nil, err
		}
		if err := tx.Adjust("proposals"+contactKey(tx, m.Peer), 1, 64); err != nil {
			return nil, err
		}
		if err := schedule(tx, expiry{"proposal", id, expires}); err != nil {
			return nil, err
		}
		return g, s.Put(tx, "proposals", tx.Blind("proposal", id), m)
	case "agree", "decline", "withdraw":
	default:
		return nil, p.ErrInvalid
	}
	m, err := currentProposal(tx, body.ReplyTo, now)
	if err == p.ErrMissing && !here && g.Kind == "withdraw" && c.Allow.Send && c.Allow.Receive {
		// A direct withdrawal can overtake an offline proposal at a relay.
		return g, holdVeto(tx, c.Card.ID, body.ReplyTo, now)
	}
	if err != nil {
		return nil, err
	}
	if m.Peer != c.Card.ID || (g.Kind == "agree" && expires > m.Expires) {
		return nil, p.ErrAuth
	}
	switch {
	case g.Kind == "withdraw":
		// Either side can withdraw. A late acceptance can never undo this.
		m.Withdrawn = true
	case m.Here == here:
		return nil, p.ErrAuth
	case m.Withdrawn:
		return nil, p.ErrConflict
	case m.Choice == "":
		m.Choice = g.Kind
		m.Response = id
	case m.Choice != g.Kind:
		// Contradictory signed decisions fail closed, independent of ordering.
		m.Choice = "conflict"
	}
	return g, s.Put(tx, "proposals", tx.Blind("proposal", body.ReplyTo), m)
}

// Withdraw is an immediate local veto. It does not require a working link,
// an available send slot, or even a still-authorized peer. The host separately
// sends a withdrawal when possible. A receipt is never inferred from this.
func (v *Vault) Withdraw(id string) error {
	if !p.ValidID(id) {
		return p.ErrInvalid
	}
	return v.db.Update(func(tx *s.Tx) error {
		key := tx.Blind("proposal", id)
		m, err := s.MustGet[proposal](tx, "proposals", key)
		if err != nil || m.Withdrawn {
			return err
		}
		m.Withdrawn = true
		return s.Put(tx, "proposals", key, m)
	})
}

func (g workGuard) mayRetry(tx *s.Tx, c contact, now int64) bool {
	gen, err := generation(tx)
	if err != nil || g.Generation != gen || c.Pair != nil && c.checkPair(tx, now) != nil {
		return false
	}
	if g.Target == "" {
		return true
	}
	if g.Kind == "notice" {
		_, err := inboundRequest(tx, c, g.Target, now)
		return err == nil
	}
	m, err := currentProposal(tx, g.Target, now)
	return err == nil && m.Peer == c.Card.ID && (!m.Withdrawn || g.Kind == "withdraw")
}

// Agreement reports the local view. The respondent waits for the proposer's
// signed receipt for its explicit vote before reporting a positive outcome.
func (v *Vault) Agreement(id string) (Agreement, error) {
	var result Agreement
	err := v.db.View(func(tx *s.Tx) error {
		var err error
		result, err = agreementAt(tx, id, v.now().Unix())
		return err
	})
	return result, err
}

func agreementAt(tx *s.Tx, id string, now int64) (Agreement, error) {
	m, err := currentProposal(tx, id, now)
	if err != nil {
		return Agreement{}, err
	}
	result := Agreement{ID: id, Proposer: tx.LocalID(), Respondent: m.Peer, Terms: m.Terms, Expires: m.Expires, State: "pending"}
	if !m.Here {
		result.Proposer, result.Respondent = m.Peer, tx.LocalID()
	}
	if m.Withdrawn {
		result.State = "withdrawn"
		return result, nil
	}
	if m.Here {
		j, err := loadJob(tx, id)
		if err != nil {
			return Agreement{}, err
		}
		if j.Guard == nil || j.Guard.Kind != "proposal" || j.Guard.Target != id || j.To != m.Peer || j.Epoch != m.Epoch {
			return Agreement{}, p.ErrCorrupt
		}
		if j.Packet == nil && j.State != "saved" {
			result.State = "inactive"
			return result, nil
		}
	}
	switch m.Choice {
	case "":
	case "decline":
		result.State = "declined"
	case "conflict":
		result.State = "conflict"
	case "agree":
		result.State = "agreed"
		if !m.Here {
			j, err := loadJob(tx, m.Response)
			if err != nil {
				return Agreement{}, err
			}
			if j.Guard == nil || j.Guard.Kind != "agree" || j.Guard.Target != id || j.To != m.Peer || j.Epoch != m.Epoch {
				return Agreement{}, p.ErrCorrupt
			}
			if j.State != "saved" || j.Receipt == nil {
				result.State = "awaiting_receipt"
				if j.Packet == nil {
					result.State = "inactive"
				}
			}
		}
	default:
		return Agreement{}, p.ErrCorrupt
	}
	return result, nil
}

func expireProposal(tx *s.Tx, e expiry) error {
	key := tx.Blind("proposal", e.ID)
	m, err := s.MustGet[proposal](tx, "proposals", key)
	if err != nil {
		return err
	}
	if m.Expires != e.At {
		return p.ErrCorrupt
	}
	if err := tx.Adjust("proposals", -1, 0); err != nil {
		return err
	}
	if err := tx.Adjust("proposals"+contactKey(tx, m.Peer), -1, 0); err != nil {
		return err
	}
	return tx.Delete("proposals", key)
}
