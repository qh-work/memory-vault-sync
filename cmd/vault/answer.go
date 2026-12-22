package main

import (
	"encoding/json/jsontext"
	"errors"
	"io"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/api"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func reasonCode(args []string) bool {
	return len(args) == 2 && args[0] == "verify-answer" && args[1] == "--reason-code"
}

// This is a local input diagnostic. It is never a peer status or a grant.
var errUndated = errors.New("undated")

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
		if err == p.ErrInvalid && a.V == 1 && a.AsOf == 0 && missingObservation(raw) {
			return errUndated
		}
		return err
	}
	// Return just the verified data to the host. Never turn it into a grant.
	return output(out, map[string]any{
		"ok": true, "authority": api.Authority, "executable": false, "untrusted": true,
		"statement": a.Statement, "as_of": a.AsOf, "expires": a.Expires,
	})
}

// Only consult the original members after strict decoding and a failed
// verification. The integer field alone can't distinguish omission, null
// and zero. Never fill in a time or try to verify a reconstructed claim.
func missingObservation(raw []byte) bool {
	var wire map[string]map[string]jsontext.Value
	if p.Decode(raw, &wire) != nil {
		return false
	}
	// Strict v1 decoding above already ruled out unknown and duplicate
	// fields. Require every other field to be present and non-null.
	const otherAnswerFields, expectedFields = 9, 6
	_, present := wire["answer"]["as_of"]
	if present || len(wire["answer"]) != otherAnswerFields || len(wire["expected"]) != expectedFields {
		return false
	}
	for _, fields := range wire {
		for _, value := range fields {
			if value.Kind() == 'n' {
				return false
			}
		}
	}
	return true
}
