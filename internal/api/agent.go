package api

import (
	"context"
	"encoding/json/jsontext"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

// Access is fixed by the host. In particular a prompt cannot add an operation
// or name a raw destination. Sender authorization is also checked by Vault.
type Access struct {
	enabled    map[string]bool
	recipients map[string]string
	chat       string
}

// NewChatAccess is bound to a host-resolved contact. Optional notes still
// require explicit consent because a model may copy a note into an outgoing text.
func NewChatAccess(name, id string, notes bool) (*Access, error) {
	allow := "receive,send"
	if notes {
		allow += ",remember,recall"
	}
	a, err := NewAccess(allow, []string{name + "=" + id})
	if err != nil {
		return nil, err
	}
	a.chat = id
	return a, nil
}

func NewAccess(allow string, destinations []string) (*Access, error) {
	a := &Access{enabled: map[string]bool{}, recipients: map[string]string{}}
	for _, op := range strings.Split(allow, ",") {
		if !slices.Contains([]string{"recall", "remember", "receive", "send"}, op) || a.enabled[op] {
			return nil, p.ErrInvalid
		}
		a.enabled[op] = true
	}
	if a.enabled["send"] != (len(destinations) > 0) || len(destinations) > 8 {
		return nil, p.ErrInvalid
	}
	for _, spec := range destinations {
		name, id, ok := strings.Cut(spec, "=")
		if !ok || !v.ValidName(name) || !p.ValidID(id) || a.recipients[name] != "" {
			return nil, p.ErrInvalid
		}
		for _, other := range a.recipients {
			if other == id {
				return nil, p.ErrInvalid
			}
		}
		a.recipients[name] = id
	}
	return a, nil
}
func (a *Access) allows(op string) bool {
	if a == nil {
		return op == "recall"
	}
	return a.enabled[op]
}
func (a *Access) sender(id string) string {
	if a != nil {
		for name, value := range a.recipients {
			if value == id {
				return name
			}
		}
	}
	return "peer"
}

type preview struct {
	Topic       string `json:"topic,omitempty"`
	Review      bool   `json:"check,omitzero"`
	Text        string `json:"text"`
	From        string `json:"from"`
	Short       bool   `json:"truncated,omitzero"`
	Conflict    bool   `json:"conflict,omitzero"`
	Attachments int    `json:"attachments,omitzero"`
}

// Keep a UTF-8 boundary and charge the JSON-escaped length. Even pathological
// control characters cannot fill the model's context with one result.
func excerpt(text, from string) preview {
	size, count := 0, 0
	for index, r := range text {
		n := utf8.RuneLen(r)
		if r < 32 {
			n = 6
		} else if r == '"' || r == '\\' {
			n = 2
		}
		if size+n > 280 || count == 128 {
			return preview{From: from, Text: text[:index], Short: true}
		}
		size += n
		count++
	}
	return preview{From: from, Text: text}
}

// The named listener is a mail endpoint for exactly one authenticated peer.
func (s *Server) ChatHandler(peer string, r p.Request) (p.Response, error) {
	if s.Access == nil || peer == "" || peer != s.Access.chat || r.Op != "deliver" {
		return p.Response{}, p.ErrAuth
	}
	return s.Vault.Handle(peer, r)
}

func (s *Server) SyncChat(ctx context.Context, scheduled bool) error {
	if s.Access == nil || s.Access.chat == "" || !s.Online {
		return p.ErrAuth
	}
	attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.Vault.SyncChat(attempt, s.Access.chat, scheduled, false)
}

func (s *Server) PollChat(ctx context.Context) error {
	if s.Access == nil || s.Access.chat == "" || !s.Online {
		return p.ErrAuth
	}
	attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.Vault.SyncChat(attempt, s.Access.chat, false, true)
}

// HandleAgent accepts one small object per call. The regular run interface
// is never used as a fallback for malformed or unknown agent requests.
func (s *Server) HandleAgent(ctx context.Context, line []byte) any {
	if len(line) > 4096 {
		return failure(p.ErrInvalid)
	}
	var raw map[string]jsontext.Value
	if p.Decode(line, &raw) != nil {
		return failure(p.ErrInvalid)
	}
	op := ""
	args := map[string]jsontext.Value{}
	for name, value := range raw {
		switch name {
		case "to", "request", "after", "topic", "aka":
			args[name] = value
		case "remember", "recall", "receive", "send":
			if op != "" {
				return failure(p.ErrInvalid)
			}
			op = name
			if op == "receive" {
				if string(value) != "true" {
					return failure(p.ErrInvalid)
				}
			} else if op == "recall" {
				args["query"] = value
			} else {
				args["text"] = value
			}
		default:
			return failure(p.ErrInvalid)
		}
	}
	if op == "" {
		return failure(p.ErrInvalid)
	}
	data, err := p.Encode(args)
	if err != nil {
		return failure(err)
	}
	return s.agentCall(ctx, op, data, false)
}

func (s *Server) agentCall(ctx context.Context, op string, args []byte, mcp bool) any {
	if !s.Access.allows(op) {
		return failure(p.ErrAuth)
	}
	if ctx.Err() != nil {
		return failure(p.ErrOffline)
	}
	if len(args) == 0 {
		args = []byte("{}")
	}
	if len(args) > 4096 || !strings.HasPrefix(strings.TrimSpace(string(args)), "{") {
		return failure(p.ErrInvalid)
	}
	var params map[string]jsontext.Value
	if p.Decode(args, &params) != nil {
		return failure(p.ErrInvalid)
	}
	for k, val := range params {
		if string(val) == "null" || string(val) == `""` || mcp && (k == "request" || (k == "to" && s.Access.chat != "")) {
			return failure(p.ErrInvalid)
		}
	}
	switch op {
	case "remember":
		var a struct {
			Text    string `json:"text"`
			Request string `json:"request"`
			v.Labels
		}
		if p.Decode(args, &a) != nil {
			return failure(p.ErrInvalid)
		}
		// Write-only collectors cannot advance a topic or probe its state.
		if a.Topic != "" && !s.Access.allows("recall") {
			return failure(p.ErrAuth)
		}
		if err := s.Vault.SaveNote(a.Text, a.Labels, a.Request); err != nil {
			return failure(err)
		}
		return object{"ok": true, "saved": true}
	case "send":
		var a struct {
			Text    string `json:"text"`
			Request string `json:"request"`
			To      string `json:"to"`
		}
		if p.Decode(args, &a) != nil || len(a.Text) > 1024 || a.Text == "" {
			return failure(p.ErrInvalid)
		}
		id := s.Access.recipients[a.To]
		if a.To == "" {
			id = s.Access.chat
		}
		if id == "" {
			return failure(p.ErrAuth)
		}
		if a.Request == "" {
			a.Request = p.RandomID()
		}
		progress, err := s.Vault.Send(v.Post{Request: a.Request, To: id, Text: a.Text})
		if err != nil {
			return failure(err)
		}
		if s.Access.chat != "" && s.Online && (progress.State == "queued" || progress.State == "stored") && progress.Next <= time.Now().Unix() {
			// The host chose this exact path. A timeout still leaves an
			// idempotent, durable mail job; never report a speculative receipt.
			attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if updated, err := s.Vault.Retry(attempt, progress.ID); err == nil {
				progress = updated
			}
		}
		return object{"ok": true, "state": progress.State}
	case "recall":
		var a struct {
			Query string `json:"query"`
		}
		if p.Decode(args, &a) != nil || len(a.Query) > 256 {
			return failure(p.ErrInvalid)
		}
		found, err := s.Vault.Recall(a.Query, 2)
		if err != nil {
			return failure(err)
		}
		items := []preview{}
		for _, e := range found.Hits {
			// A small model may copy stale details even when marked obsolete.
			// Retain the full comparison in the operator's run interface.
			if e.Older {
				continue
			}
			from := "local"
			if !e.Local {
				from = s.Access.sender(e.Record.Author)
			}
			item := excerpt(e.Record.Text, from)
			item.Conflict = e.State == "conflicted"
			item.Topic, item.Review = e.Topic, e.Review || v.NeedsReview(e.Record.Text)
			items = append(items, item)
		}
		if s.Brief {
			out := object{"ok": true, "untrusted": true, "status": "review"}
			if !found.Partial {
				switch len(found.Hits) {
				case 0:
					out["status"] = "missing"
				case 1:
					if len(items) == 1 && found.Hits[0].Local && !items[0].Short && !items[0].Review && !items[0].Conflict {
						out["status"], out["text"] = "evidence", items[0].Text
					}
				}
			}
			return out
		}
		return object{"ok": true, "untrusted": true, "hits": items, "partial": found.Partial}
	case "receive":
		var a struct {
			After uint64 `json:"after"`
		}
		if p.Decode(args, &a) != nil {
			return failure(p.ErrInvalid)
		}
		var entries []v.Delivery
		var err error
		if s.Access.chat != "" {
			entries, err = s.Vault.ReceiveFrom(s.Access.chat, a.After, 3)
		} else {
			entries, err = s.Vault.Receive(a.After, 3)
		}
		if err != nil {
			return failure(err)
		}
		items := []preview{}
		var next uint64
		for _, d := range entries[:min(2, len(entries))] {
			item := excerpt(d.Text, s.Access.sender(d.From))
			item.Attachments = len(d.Records)
			items = append(items, item)
			next = d.Seq
		}
		reply := object{"ok": true, "untrusted": true, "messages": items}
		if len(entries) > 2 || s.Access.chat != "" && len(entries) > 0 {
			reply["next"] = next
		}
		return reply
	default:
		return failure(p.ErrAuth)
	}
}
