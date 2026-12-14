package protocol

import "regexp"

const (
	answerRole   = "answer-v1"
	maxAnswerAge = 86400
)

var answerRule = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,95}$`)

// AnswerClaim binds one statement to a particular request and recipient.
// QuestionSHA256 covers the exact UTF-8 request text, including whitespace.
type AnswerClaim struct {
	V              int    `json:"v"`
	From           string `json:"from"`
	To             string `json:"to"`
	ReplyTo        string `json:"reply_to"`
	QuestionSHA256 string `json:"question_sha256"`
	Rule           string `json:"rule"`
	Statement      string `json:"statement"`
	AsOf           int64  `json:"as_of"`
	Expires        int64  `json:"expires"`
}

type SignedAnswer struct {
	AnswerClaim
	Signature []byte `json:"signature"`
}

func (c AnswerClaim) check() error {
	if c.V != 1 || !ValidID(c.From) || !ValidID(c.To) || c.From == c.To ||
		!ValidID(c.ReplyTo) || !ValidID(c.QuestionSHA256) || c.QuestionSHA256 == Digest(nil) ||
		!answerRule.MatchString(c.Rule) || c.AsOf <= 0 || c.Expires <= c.AsOf ||
		c.Expires-c.AsOf > maxAnswerAge || c.Expires > MaxRevision {
		return ErrInvalid
	}
	if err := Text(c.Rule, 96); err != nil {
		return err
	}
	return Text(c.Statement, 2048)
}

// SignAnswer requires the caller to derive the digest from the original request.
func (i *Identity) SignAnswer(claim AnswerClaim, now int64) (*SignedAnswer, error) {
	if claim.From != i.ID {
		return nil, ErrAuth
	}
	if err := claim.check(); err != nil {
		return nil, err
	}
	if now < claim.AsOf || now >= claim.Expires {
		return nil, ErrExpired
	}
	sig, err := i.sign(answerRole, claim)
	if err != nil {
		return nil, err
	}
	return &SignedAnswer{claim, sig}, nil
}

// authenticate checks a structurally valid answer without assuming that the
// transport knows the original question or the host's policy.
func (a SignedAnswer) authenticate(from string, now int64) error {
	if now < a.AsOf || now >= a.Expires {
		return ErrExpired
	}
	if a.From != from || !verify(from, answerRole, a.AnswerClaim, a.Signature) {
		return ErrAuth
	}
	return nil
}

// Verify checks the host's independently supplied context and freshness in
// seconds. A valid signature attests to the source, never to truth or authority.
func (a SignedAnswer) Verify(from, to, replyTo, question, rule string, maxAge, now int64) error {
	if maxAge < 1 || maxAge > maxAnswerAge {
		return ErrInvalid
	}
	if err := Text(question, MaxMessageBytes); err != nil {
		return err
	}
	if err := a.AnswerClaim.check(); err != nil {
		return err
	}
	if a.To != to || a.ReplyTo != replyTo || a.Rule != rule || a.QuestionSHA256 != Digest([]byte(question)) {
		return ErrAuth
	}
	if err := a.authenticate(from, now); err != nil {
		return err
	}
	if now-a.AsOf > maxAge {
		return ErrExpired
	}
	return nil
}
