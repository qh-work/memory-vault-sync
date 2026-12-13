package vault

import (
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// Handle is the entire remote API. There is no remote recall, command,
// configuration, record approval, relay grant or outbound dialing operation.
func (v *Vault) Handle(peer string, req p.Request) (p.Response, error) {
	if !p.ValidID(peer) || peer == v.ID() {
		return p.Response{}, p.ErrAuth
	}
	if err := req.Validate(); err != nil {
		return p.Response{}, err
	}
	switch req.Op {
	case "deliver":
		if req.Packet.From != peer {
			return p.Response{}, p.ErrAuth
		}
		receipt, _, err := v.save(*req.Packet, "")
		if err != nil {
			return p.Response{}, err
		}
		return p.Response{Receipt: &receipt}, nil
	case "put":
		return v.put(peer, *req.Packet)
	case "fetch":
		return v.fetch(peer, req.After, req.Through)
	case "check":
		return v.check(peer, req.Peer, req.ID)
	case "confirm":
		return p.Response{}, v.confirm(peer, *req.Receipt)
	case "join":
		return v.joinPeer(peer, *req.Card)
	case "publish":
		return p.Response{}, v.publish(peer, *req.Card)
	case "find":
		return v.findAt(req.ID, req.Position)
	default:
		return p.Response{}, p.ErrInvalid
	}
}
