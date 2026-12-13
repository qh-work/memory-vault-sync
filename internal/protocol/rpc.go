package protocol

// Every request runs over an authenticated connection. Sender identity is
// independently taken from the transport, never from a query argument.
type Request struct {
	Position int      `json:"position,omitzero"`
	Op       string   `json:"op"`
	Packet   *Packet  `json:"packet,omitempty"`
	Receipt  *Receipt `json:"receipt,omitempty"`
	Peer     string   `json:"peer,omitempty"`
	ID       string   `json:"id,omitempty"`
	After    uint64   `json:"after,omitzero"`
	Through  uint64   `json:"through,omitzero"`
	Card     *Card    `json:"card,omitempty"`
}

func (r Request) Validate() error {
	var expect = Request{Op: r.Op}
	switch r.Op {
	case "deliver", "put":
		if r.Packet == nil {
			return ErrInvalid
		}
		expect.Packet = r.Packet
	case "confirm":
		if r.Receipt == nil {
			return ErrInvalid
		}
		expect.Receipt = r.Receipt
	case "check":
		if !ValidID(r.Peer) || !ValidID(r.ID) {
			return ErrInvalid
		}
		expect.Peer, expect.ID = r.Peer, r.ID
	case "fetch":
		if r.Through > MaxRevision || (r.After == 0) != (r.Through == 0) || r.After != 0 && r.After >= r.Through {
			return ErrInvalid
		}
		expect.After, expect.Through = r.After, r.Through
	case "find":
		if !ValidID(r.ID) || r.Position < 0 || r.Position > 2 {
			return ErrInvalid
		}
		expect.ID, expect.Position = r.ID, r.Position
	case "pair":
		if r.Card == nil || !ValidID(r.ID) {
			return ErrInvalid
		}
		expect.Card, expect.ID = r.Card, r.ID
	case "publish", "join":
		if r.Card == nil {
			return ErrInvalid
		}
		expect.Card = r.Card
	default:
		return ErrInvalid
	}
	if r != expect {
		return ErrInvalid
	}
	return nil
}

type Item struct {
	Seq    uint64 `json:"seq"`
	Packet Packet `json:"packet"`
}
type Response struct {
	Router   *Card    `json:"router,omitempty"`
	Admitted bool     `json:"admitted,omitzero"`
	After    uint64   `json:"after,omitzero"`
	Through  uint64   `json:"through,omitzero"`
	Error    string   `json:"error,omitempty"`
	Receipt  *Receipt `json:"receipt,omitempty"`
	Stored   bool     `json:"stored,omitzero"`
	Items    []Item   `json:"items,omitempty"`
	Found    *Card    `json:"found,omitempty"`
	Closer   []Card   `json:"closer,omitempty"`
}
