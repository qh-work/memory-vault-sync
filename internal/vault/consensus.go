package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

const MaxRespondents = 16

// A trusted local host pins the exact roster and packet IDs for one round.
// They are neither supplied nor discovered by remote messages.
type Member struct {
	Peer     string `json:"peer"`
	Proposal string `json:"proposal"`
}

type Round struct {
	Terms   string   `json:"terms_sha256"`
	Members []Member `json:"members"`
}

type Tally struct {
	State      string `json:"state"`
	Total      int    `json:"total"`
	Agreed     int    `json:"agreed"`
	Terms      string `json:"terms_sha256"`
	Expires    int64  `json:"expires"`
	Executable bool   `json:"executable"`
}

// Consensus reads a single snapshot of this proposer's evidence. There is no
// election or gossip. A partition can hide a withdrawal, so even a unanimous
// result is advisory and never authorizes an action or a memory write.
func (v *Vault) Consensus(r Round) (Tally, error) {
	if !p.ValidID(r.Terms) || len(r.Members) < 2 || len(r.Members) > MaxRespondents {
		return Tally{}, p.ErrInvalid
	}
	peers, packets := map[string]bool{}, map[string]bool{}
	for _, m := range r.Members {
		if !p.ValidID(m.Peer) || !p.ValidID(m.Proposal) || m.Peer == v.ID() || peers[m.Peer] || packets[m.Proposal] {
			return Tally{}, p.ErrInvalid
		}
		peers[m.Peer], packets[m.Proposal] = true, true
	}
	out := Tally{State: "pending", Total: len(r.Members), Terms: r.Terms}
	err := v.db.View(func(tx *s.Tx) error {
		now := v.now().Unix()
		for _, m := range r.Members {
			a, err := agreementAt(tx, m.Proposal, now)
			if err != nil {
				return err
			}
			if a.Proposer != v.ID() || a.Respondent != m.Peer {
				return p.ErrAuth
			}
			if a.Terms != r.Terms {
				return p.ErrConflict
			}
			if out.Expires == 0 || a.Expires < out.Expires {
				out.Expires = a.Expires
			}
			switch a.State {
			case "agreed":
				out.Agreed++
			case "pending":
			default:
				out.State = "not_agreed"
			}
		}
		if out.Agreed == out.Total {
			out.State = "unanimous"
		}
		return nil
	})
	if err != nil {
		return Tally{}, err
	}
	return out, nil
}
