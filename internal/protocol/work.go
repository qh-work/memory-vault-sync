package protocol

// Work declares the sender's intent. Memory is a suggestion for local review.
type Work struct {
	V      int    `json:"v"`
	Kind   string `json:"kind"`
	Memory string `json:"memory,omitempty"`
}

// CheckWork checks the wire shape. The vault checks the referenced packet,
// its direction and the current grants before applying a decision.
func (c Content) CheckWork() error {
	w := c.Work
	if a := c.Answer; a != nil {
		if w == nil || w.V != 1 || w.Kind != "notice" || w.Memory != "" ||
			c.Text != "" || len(c.Records) != 0 || c.ReplyTo != a.ReplyTo || len(a.Signature) != SignatureSize {
			return ErrInvalid
		}
		return a.AnswerClaim.check()
	}
	if w == nil {
		return nil
	}
	if w.V != 1 || len(c.Records) != 0 {
		return ErrInvalid
	}
	switch w.Kind {
	case "notice", "request":
		if w.Memory != "" && w.Memory != "session" && w.Memory != "review" {
			return ErrInvalid
		}
	case "command", "proposal":
		if w.Memory != "" {
			return ErrInvalid
		}
	case "agree", "decline", "withdraw":
		if c.Text != "" || w.Memory != "" || !ValidID(c.ReplyTo) {
			return ErrInvalid
		}
		return nil
	default:
		return ErrInvalid
	}
	if c.ReplyTo != "" && (w.Kind != "notice" || !ValidID(c.ReplyTo)) {
		return ErrInvalid
	}
	return Text(c.Text, MaxMessageBytes)
}
