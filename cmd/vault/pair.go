package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

// The bridge belongs to the operator. No ordinary agent, admin RPC or running
// network listener can construct invitations or turn a contact into a grant.
func pairCommand(ctx context.Context, db *s.DB, c settings, op string, in io.Reader, out io.Writer) error {
	if op == "unpair" {
		host, err := v.New(db, v.Options{})
		if err != nil {
			return err
		}
		if err := host.Unpair(c.as); err != nil {
			return err
		}
		return output(out, map[string]string{"unpaired": c.as})
	}
	chat := v.Chat{ID: c.expect, Scope: link.Scope(c.scope), Via: c.via}
	identity := db.Identity()
	network, err := link.New(identity, chat.Scope)
	if err != nil {
		return err
	}
	host, err := v.New(db, v.Options{Transport: network})
	if err != nil {
		return err
	}
	if c.renew {
		chat.ID, err = host.RenewID(c.as)
		if err != nil {
			return err
		}
		c.expect = chat.ID
	}
	var token string
	var inv p.Invitation
	if op == "pair" {
		token, err = readHostInput(ctx, in, p.MaxInvite, true)
		if err != nil {
			return err
		}
		inv, err = identity.ReadInvite(token, c.expect, c.via, time.Now().Unix())
		if err != nil {
			return err
		}
		chat.ID = inv.Card.ID
	}
	var listener net.Listener
	var endpoints []string
	if chat.Via == "" {
		listener, err = net.Listen("tcp", c.listen)
		if err != nil {
			return p.ErrBusy
		}
		defer listener.Close()
		chat.Bind = listener.Addr().String()
		endpoints = []string{chat.Bind}
	}
	if err := host.CheckChat(c.as, chat); err != nil {
		return err
	}
	local, err := host.PairCard(endpoints)
	if err != nil {
		return err
	}
	if op == "invite" {
		var high uint64
		if chat.Via != "" {
			high, err = host.PairWatermark(ctx, chat.Via)
			if err != nil {
				return err
			}
		}
		now := time.Now()
		until := now.Add(p.InviteTTL).Truncate(time.Second)
		token, err = identity.Invite(local, c.expect, c.via, now)
		if err != nil {
			return err
		}
		active, cancel := context.WithDeadline(ctx, until)
		defer cancel()
		if c.out == "" {
			if _, err := fmt.Fprintln(out, token); err != nil {
				return err
			}
		} else {
			// Many terminals silently truncate a v2 invitation. Never
			// overwrite another file or echo a file-based invitation.
			if err := s.WriteNew(c.out, func(w io.Writer) error {
				_, err := fmt.Fprintln(w, token)
				return err
			}); err != nil {
				return err
			}
			if err := output(out, map[string]bool{"ready": true}); err != nil {
				return err
			}
		}
		if chat.Via != "" {
			chat.ID, err = host.AwaitPair(active, c.as, chat, token, high)
		} else {
			err = network.ServeInvite(active, listener, func(peer, proof string, card p.Card) error {
				if !time.Now().Before(until) || !p.Proves(proof, token) || c.expect != "" && peer != c.expect {
					return p.ErrAuth
				}
				candidate := chat
				candidate.ID = peer
				if err := host.BindChat(c.as, candidate, card); err != nil {
					return err
				}
				chat = candidate
				return nil
			})
		}
		if err != nil {
			return err
		}
	} else {
		active, cancel := context.WithDeadline(ctx, time.Unix(inv.Until, 0))
		defer cancel()
		if chat.Via != "" {
			if err := host.AnswerPair(active, inv, local, token); err != nil {
				return err
			}
		} else {
			req := p.Request{Op: "pair", ID: p.Digest([]byte(token)), Card: &local}
			reply, err := network.Exchange(active, inv.Card, req)
			if err != nil {
				return err
			}
			if !reply.Admitted || reply.Error != "" {
				return p.ErrAuth
			}
		}
		if active.Err() != nil {
			return p.ErrExpired
		}
		if err := host.BindChat(c.as, chat, inv.Card); err != nil {
			return err
		}
	}
	return output(out, map[string]string{"paired": c.as, "id": chat.ID})
}
