// Package api exposes a local-only NDJSON interface and an MCP adapter.
// Operator grants are never present on the peer transport or in MCP.
package api

import (
	"bytes"
	"context"
	"encoding/json/jsontext"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

const Authority = "untrusted_evidence_only"

type Server struct {
	Access    *Access
	Vault     *v.Vault
	Session   *Session
	Notes     *NoteHost
	Endpoints []string
	Admin     bool
	Send      bool
	Online    bool
	Brief     bool
	// Set only on an individual request's shallow copy by the MCP adapter.
	perRequest bool
}

type Request struct {
	Op   string         `json:"op"`
	Args jsontext.Value `json:"args,omitempty"`
}
type Response struct {
	OK        bool   `json:"ok"`
	Authority string `json:"authority"`
	Error     string `json:"error,omitempty"`
	Result    any    `json:"result,omitempty"`
}

func (s *Server) Handle(ctx context.Context, line []byte) Response {
	// A session host must not reach the operator API, even when an embedder
	// accidentally leaves a full Vault and admin grants attached.
	if s.Session != nil || s.Notes != nil {
		return failure(p.ErrAuth)
	}
	var req Request
	if err := p.Decode(line, &req); err != nil {
		return failure(err)
	}
	return s.execute(ctx, req)
}
func failure(err error) Response { return Response{Error: p.Code(err), Authority: Authority} }
func (s *Server) execute(ctx context.Context, req Request) Response {
	result, err := s.run(ctx, req)
	if err != nil {
		return failure(err)
	}
	return Response{OK: true, Authority: Authority, Result: result}
}

type byID struct {
	ID string `json:"id"`
}
type limit struct {
	Limit int `json:"limit"`
}

// Decode directly into each operation's closed schema. Never dispatch based on
// the contents of a recalled record or an inbox payload.
func (s *Server) run(ctx context.Context, r Request) (any, error) {
	if len(r.Args) == 0 {
		r.Args = []byte("{}")
	}
	if !bytes.HasPrefix(bytes.TrimSpace(r.Args), []byte("{")) {
		return nil, p.ErrInvalid
	}
	decode := func(dst any) error { return p.Decode(r.Args, dst) }
	empty := func() error { return decode(&struct{}{}) }
	vault := s.Vault
	switch r.Op {
	case "status":
		if err := empty(); err != nil {
			return nil, err
		}
		return vault.Status()
	case "remember":
		var a v.Note
		if err := decode(&a); err != nil {
			return nil, err
		}
		id, err := vault.Remember(a)
		return byID{id}, err
	case "recall":
		a := struct {
			Query string `json:"query"`
			Limit int    `json:"limit"`
		}{Limit: 6}
		if err := decode(&a); err != nil {
			return nil, err
		}
		return vault.Recall(a.Query, a.Limit)
	case "inspect", "progress", "retry":
		var a byID
		if err := decode(&a); err != nil {
			return nil, err
		}
		switch r.Op {
		case "inspect":
			return vault.Inspect(a.ID)
		case "progress":
			return vault.Progress(a.ID)
		default:
			if !s.Online || (!s.Admin && !s.Send) {
				return nil, p.ErrAuth
			}
			return vault.Retry(ctx, a.ID)
		}
	case "receive":
		a := struct {
			After uint64 `json:"after"`
			Limit int    `json:"limit"`
		}{Limit: 4}
		if err := decode(&a); err != nil {
			return nil, err
		}
		return vault.Receive(a.After, a.Limit)
	case "send":
		if !s.Admin && !s.Send {
			return nil, p.ErrAuth
		}
		var a v.Post
		if err := decode(&a); err != nil {
			return nil, err
		}
		if len(a.Memories) > 0 && !s.Admin {
			return nil, p.ErrAuth
		}
		if a.Work != nil && !s.Admin && a.Work.Kind != "notice" && a.Work.Kind != "request" {
			return nil, p.ErrAuth
		}
		return vault.Send(a)
	case "sync":
		if !s.Online {
			return nil, p.ErrOffline
		}
		a := limit{Limit: 16}
		if err := decode(&a); err != nil {
			return nil, err
		}
		return vault.Sync(ctx, a.Limit)
	}
	if !s.Admin {
		return nil, p.ErrAuth
	}
	switch r.Op {
	case "answer":
		var a v.AnswerArgs
		if err := decode(&a); err != nil {
			return nil, err
		}
		return vault.Answer(a)
	case "withdraw":
		var a byID
		if err := decode(&a); err != nil {
			return nil, err
		}
		if err := vault.Withdraw(a.ID); err != nil {
			return nil, err
		}
		return object{"local": "withdrawn", "notification_sent": false}, nil
	case "agreement":
		var a byID
		if err := decode(&a); err != nil {
			return nil, err
		}
		return vault.Agreement(a.ID)
	case "consensus":
		var a v.Round
		if err := decode(&a); err != nil {
			return nil, err
		}
		return vault.Consensus(a)
	case "card":
		var a struct {
			Renew bool `json:"renew"`
		}
		if err := decode(&a); err != nil {
			return nil, err
		}
		if a.Renew {
			return vault.PairCard(s.Endpoints)
		}
		return vault.Card(s.Endpoints)
	case "trust":
		var a struct {
			v.Peer
			Expected string `json:"expected"`
			Restore  bool   `json:"restore"`
		}
		if err := decode(&a); err != nil {
			return nil, err
		}
		return nil, vault.Trust(a.Expected, a.Peer, a.Restore)
	case "revoke", "consume", "peer", "forget", "sharing", "cancel":
		var a byID
		if err := decode(&a); err != nil {
			return nil, err
		}
		switch r.Op {
		case "forget":
			return nil, vault.Forget(a.ID)
		case "sharing":
			return vault.Sharing(a.ID)
		case "cancel":
			return vault.Cancel(a.ID)
		case "revoke":
			return nil, vault.Revoke(a.ID)
		case "consume":
			return nil, vault.Consume(a.ID)
		default:
			return vault.Peer(a.ID)
		}
	case "lookup":
		if !s.Online {
			return nil, p.ErrOffline
		}
		a := struct {
			byID
			Spread int `json:"spread"`
		}{Spread: 3}
		if err := decode(&a); err != nil {
			return nil, err
		}
		return vault.Locate(ctx, a.ID, a.Spread)
	case "lane":
		var a v.Lane
		if err := decode(&a); err != nil {
			return nil, err
		}
		return nil, vault.SetLane(a)
	case "accept":
		var a struct {
			ID       string   `json:"id"`
			Memories []string `json:"memories"`
		}
		if err := decode(&a); err != nil {
			return nil, err
		}
		return nil, vault.Accept(a.ID, a.Memories)
	case "join", "announce", "refresh":
		if !s.Online {
			return nil, p.ErrOffline
		}
		a := struct {
			Copies int  `json:"copies"`
			Spread *int `json:"spread"`
		}{Copies: 5}
		if r.Op != "announce" {
			if err := empty(); err != nil {
				return nil, err
			}
		} else if err := decode(&a); err != nil {
			return nil, err
		}
		if _, err := vault.Card(s.Endpoints); err != nil {
			return nil, err
		}
		if r.Op == "refresh" {
			return vault.Refresh(ctx)
		}
		if r.Op == "join" {
			return vault.Join(ctx)
		}
		spread := min(3, a.Copies)
		if a.Spread != nil {
			spread = *a.Spread
		}
		return vault.Announce(ctx, a.Copies, spread)
	case "sweep":
		a := limit{Limit: 128}
		if err := decode(&a); err != nil {
			return nil, err
		}
		n, err := vault.Sweep(a.Limit)
		return map[string]int{"reclaimed": n}, err
	default:
		return nil, p.ErrInvalid
	}
}
