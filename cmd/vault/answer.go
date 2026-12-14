package main

import (
	"io"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/api"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// The caller supplies the expected context independently. Keep it separate
// from the portable object and never take a verification time from stdin.
type answerCheck struct {
	Answer   p.SignedAnswer `json:"answer"`
	Expected struct {
		From     string `json:"from"`
		To       string `json:"to"`
		ReplyTo  string `json:"reply_to"`
		Question string `json:"question"`
		Rule     string `json:"rule"`
		MaxAge   int64  `json:"max_age"`
	} `json:"expected"`
}

func verifyAnswer(in io.Reader, out io.Writer, now func() time.Time) error {
	raw, err := io.ReadAll(io.LimitReader(in, p.MaxFrame+1))
	if err != nil {
		return p.ErrInvalid
	}
	defer clear(raw)
	var check answerCheck
	if err := p.Decode(raw, &check); err != nil {
		return err
	}
	a, e := check.Answer, check.Expected
	if err := a.Verify(e.From, e.To, e.ReplyTo, e.Question, e.Rule, e.MaxAge, now().Unix()); err != nil {
		return err
	}
	// Return just the verified data to the host. Never turn it into a grant.
	return output(out, map[string]any{
		"ok": true, "authority": api.Authority, "executable": false, "untrusted": true,
		"statement": a.Statement, "as_of": a.AsOf, "expires": a.Expires,
	})
}
