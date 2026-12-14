package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

// AnswerArgs is host input. The vault derives the signer and the digest
// from the authenticated profile and the complete question it received.
type AnswerArgs struct {
	Request   string `json:"request"`
	To        string `json:"to"`
	ReplyTo   string `json:"reply_to"`
	Question  string `json:"question"`
	Rule      string `json:"rule"`
	Statement string `json:"statement"`
	AsOf      int64  `json:"as_of"`
	Expires   int64  `json:"expires"`
}

// Answer queues one signed notice. Ordinary Post values cannot carry a
// signed answer or choose its author, digest, attachments or memory hint.
func (v *Vault) Answer(a AnswerArgs) (Progress, error) {
	if !p.ValidID(a.ReplyTo) {
		return Progress{}, p.ErrInvalid
	}
	if err := p.Text(a.Question, p.MaxMessageBytes); err != nil {
		return Progress{}, err
	}
	post := Post{Request: a.Request, To: a.To, ReplyTo: a.ReplyTo, Work: &p.Work{V: 1, Kind: "notice"}}
	return v.send(post, &a)
}

// Called inside once after validating the live request's peer, epoch and
// generation. A signed deadline must be honored exactly, never shortened.
func (a AnswerArgs) checkRequest(tx *s.Tx, request savedMessage, now int64) error {
	if a.Expires > request.Expires {
		return p.ErrInvalid
	}
	if request.Receipt.At > now || a.Expires <= now || a.Expires-now < 60 {
		return p.ErrExpired
	}
	d, err := s.MustGet[Delivery](tx, "inbox", s.Number(request.Seq))
	if err != nil {
		return err
	}
	if d.Seq != request.Seq || d.ID != a.ReplyTo || d.From != a.To ||
		d.Expires != 0 && d.Expires != request.Expires || d.Work == nil || d.Work.Kind != "request" || d.CheckWork() != nil {
		return p.ErrCorrupt
	}
	// Earlier profiles did not expose the authenticated deadline to the
	// operator. Require a new question instead of signing a guessed window.
	if d.Expires == 0 {
		return p.ErrAuth
	}
	if d.Text != a.Question {
		return p.ErrConflict
	}
	return nil
}

func (a AnswerArgs) claim(from string) p.AnswerClaim {
	return p.AnswerClaim{
		V: 1, From: from, To: a.To, ReplyTo: a.ReplyTo, QuestionSHA256: p.Digest([]byte(a.Question)),
		Rule: a.Rule, Statement: a.Statement, AsOf: a.AsOf, Expires: a.Expires,
	}
}
