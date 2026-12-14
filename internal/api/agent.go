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
	a, err := NewInboxAccess(name, id)
	if err != nil {
		return nil, err
	}
	a.enabled["send"] = true
	if notes {
		a.enabled["remember"], a.enabled["recall"] = true, true
	}
	return a, nil
}

// NewInboxAccess keeps the paired name for display and restricts both the
// listener and the inbox cursor to that peer. It grants no outbox access.
func NewInboxAccess(name, id string) (*Access, error) {
	if !v.ValidName(name) || !p.ValidID(id) {
		return nil, p.ErrInvalid
	}
	return &Access{
		enabled:    map[string]bool{"receive": true},
		recipients: map[string]string{name: id},
		chat:       id,
	}, nil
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

// NotesOnly excludes mail even when the network is disabled.
func (a *Access) NotesOnly() bool {
	return !a.allows("send") && !a.allows("receive")
}

// NoteHost keeps one client's view across requests. Acquire returns a
// short-lived exclusive handle, released before writing anything to stdout.
type NoteHost struct {
	Acquire func(context.Context) (*v.Vault, func() error, error)
	view    v.TopicView
}

// A temporary session cannot inherit mail access even if an embedding host
// accidentally attaches a broader allowlist or a persistent Vault.
func (s *Server) allowsAgent(op string) bool {
	return s.Access.allows(op) && (s.Session == nil && s.Notes == nil || op == "remember" || op == "recall")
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
	Aka         string `json:"aka,omitempty"`
	Revision    string `json:"rev,omitempty"`
	Review      bool   `json:"check,omitzero"`
	Text        string `json:"text"`
	From        string `json:"from"`
	Short       bool   `json:"truncated,omitzero"`
	Conflict    bool   `json:"conflict,omitzero"`
	Attachments int    `json:"attachments,omitzero"`
	Intent      string `json:"intent,omitempty"`
	Memory      string `json:"memory,omitempty"`
	Ref         string `json:"ref,omitempty"`
	Disposition string `json:"disposition,omitempty"`
	Withheld    bool   `json:"withheld,omitzero"`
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
	if !s.allowsAgent("receive") || peer == "" || peer != s.Access.chat || r.Op != "deliver" {
		return p.Response{}, p.ErrAuth
	}
	return s.Vault.Handle(peer, r)
}

func (s *Server) SyncChat(ctx context.Context, scheduled bool) error {
	return s.syncChat(ctx, scheduled, false)
}

func (s *Server) PollChat(ctx context.Context) error {
	return s.syncChat(ctx, false, true)
}

func (s *Server) syncChat(ctx context.Context, scheduled, inboundOnly bool) error {
	if !s.allowsAgent("receive") || s.Access.chat == "" || !s.Online {
		return p.ErrAuth
	}
	attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.Vault.SyncChat(attempt, s.Access.chat, scheduled, inboundOnly || !s.allowsAgent("send"))
}

// HandleSingleEdit is for hosts starting a process per operation. Only the
// text comes from stdin. The host supplies the topic and precondition on
// writes. On reads, stdin is the exact name selected by the host.
func (s *Server) HandleSingleEdit(ctx context.Context, input, topic, aka, expected string) any {
	if s.Vault == nil || s.Notes != nil || s.Session != nil || s.Brief || s.Online ||
		!s.Access.NotesOnly() || !s.allowsAgent("recall") || s.allowsAgent("remember") != (expected != "") {
		return failure(p.ErrAuth)
	}
	if ctx.Err() != nil {
		return failure(p.ErrOffline)
	}
	if expected != "" {
		if topic == "" {
			return failure(p.ErrInvalid)
		}
		if expected == "new" {
			expected = ""
		}
		rev, err := s.Vault.SaveRevision(input, v.Labels{Topic: topic, Aka: aka}, expected)
		if err != nil {
			return failure(err)
		}
		return object{"ok": true, "saved": true, "rev": rev}
	}
	if topic != "" || aka != "" {
		return failure(p.ErrInvalid)
	}
	hit, alias, err := s.Vault.ReadTopic(input)
	if err != nil {
		return failure(err)
	}
	items := []preview{}
	if hit.Topic != "" {
		item := excerpt(hit.Record.Text, "local")
		item.Topic, item.Aka = hit.Topic, alias
		item.Conflict = hit.State == "conflicted"
		item.Review = v.NeedsReview(hit.Record.Text)
		if !item.Short && !item.Review && !item.Conflict {
			item.Revision = hit.Revision()
		}
		items = append(items, item)
	}
	return object{"ok": true, "untrusted": true, "hits": items, "partial": false}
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
		case "after", "wait_ms":
			// Validate the original number. Canonicalizing a fractional
			// cursor or timeout first could round it to a valid integer.
			var n uint64
			if p.Decode(value, &n) != nil {
				return failure(p.ErrInvalid)
			}
			args[name] = value
		case "to", "request", "topic", "aka", "intent", "memory", "reply":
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
	if !s.allowsAgent(op) {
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
	for _, val := range params {
		if string(val) == "null" || string(val) == `""` {
			return failure(p.ErrInvalid)
		}
	}
	// MCP cannot supply host retry keys or override a pinned destination.
	if mcp && params["request"] != nil {
		return failure(p.ErrInvalid)
	}
	// Waiting is an explicit host choice on the paired JSON Lines interface.
	// Never add it to MCP, one-shot commands, or broad access grants.
	if params["wait_ms"] != nil && (mcp || op != "receive" || s.Access.chat == "" || !s.Online) {
		return failure(p.ErrInvalid)
	}
	if mcp && params["to"] != nil && (op != "send" || s.Access.chat != "") {
		return failure(p.ErrInvalid)
	}
	// Write-only collectors cannot advance a topic or probe its state.
	if op == "remember" && params["topic"] != nil && !s.allowsAgent("recall") {
		return failure(p.ErrAuth)
	}
	if params["if_rev"] != nil && (!s.revisions() || op != "remember" || params["topic"] == nil) {
		return failure(p.ErrInvalid)
	}
	if s.Session != nil {
		return s.Session.call(op, args)
	}
	if s.Notes != nil {
		local := *s
		db, release, err := s.Notes.Acquire(ctx)
		if err != nil {
			return failure(err)
		}
		local.Vault = db
		before := local.Notes.view
		reply := local.agentAction(ctx, op, args)
		if err := release(); err != nil {
			// The caller will only see a failure, even if a write committed.
			local.Notes.view = before
			return failure(err)
		}
		return reply
	}
	return s.agentAction(ctx, op, args)
}

func (s *Server) agentAction(ctx context.Context, op string, args []byte) any {
	if ctx.Err() != nil {
		return failure(p.ErrOffline)
	}
	switch op {
	case "remember":
		var a struct {
			Text    string `json:"text"`
			Request string `json:"request"`
			IfRev   string `json:"if_rev"`
			v.Labels
		}
		if p.Decode(args, &a) != nil {
			return failure(p.ErrInvalid)
		}
		var err error
		var revision string
		if s.revisions() {
			revision, err = s.Vault.SaveRevision(a.Text, a.Labels, a.IfRev)
		} else if s.Notes != nil {
			err = s.Notes.view.Save(s.Vault, a.Text, a.Labels, a.Request)
		} else {
			err = s.Vault.SaveNote(a.Text, a.Labels, a.Request)
		}
		if err != nil {
			return failure(err)
		}
		out := object{"ok": true, "saved": true}
		if revision != "" {
			out["rev"] = revision
		}
		return out
	case "send":
		var a struct {
			Text    string `json:"text"`
			Request string `json:"request"`
			To      string `json:"to"`
			Intent  string `json:"intent"`
			Memory  string `json:"memory"`
			Reply   string `json:"reply"`
		}
		if p.Decode(args, &a) != nil || len(a.Text) > 1024 || a.Text == "" {
			return failure(p.ErrInvalid)
		}
		var work *p.Work
		if a.Reply != "" {
			if !s.allowsAgent("receive") {
				return failure(p.ErrAuth)
			}
			if len(a.Reply) != 22 || a.Intent != "" && a.Intent != "notice" {
				return failure(p.ErrInvalid)
			}
			a.Intent = "notice"
		}
		if a.Intent != "" || a.Memory != "" {
			if a.Intent != "notice" && a.Intent != "request" ||
				a.Memory != "" && a.Memory != "session" && a.Memory != "review" {
				return failure(p.ErrInvalid)
			}
			work = &p.Work{V: 1, Kind: a.Intent, Memory: a.Memory}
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
		post := v.Post{Request: a.Request, To: id, Text: a.Text, Work: work}
		var progress v.Progress
		var err error
		if a.Reply != "" {
			progress, err = s.Vault.Reply(post, a.Reply)
		} else {
			progress, err = s.Vault.Send(post)
		}
		if err != nil {
			return failure(err)
		}
		ref := progress.Ref
		if s.Access.chat != "" && s.Online && (progress.State == "queued" || progress.State == "stored") && progress.Next <= time.Now().Unix() {
			// The host chose this exact path. A timeout still leaves an
			// idempotent, durable mail job; never report a speculative receipt.
			attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if updated, err := s.Vault.Retry(attempt, progress.ID); err == nil {
				progress = updated
			}
		}
		reply := object{"ok": true, "state": progress.State}
		if ref != "" {
			reply["ref"] = ref
		}
		return reply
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
			if !s.Brief && !item.Short {
				item.Revision = s.observed(e)
			}
			items = append(items, item)
		}
		if s.Brief {
			// An old alias can locate a successor for review. Only show the
			// text to a brief client when the current record also matches.
			out := object{"ok": true, "untrusted": true, "status": "review"}
			if !found.Partial {
				switch len(found.Hits) {
				case 0:
					out["status"] = "missing"
				case 1:
					if e := found.Hits[0]; e.Local && e.CurrentMatch && len(items) == 1 &&
						!items[0].Short && !items[0].Review && !items[0].Conflict {
						out["status"], out["text"] = "evidence", items[0].Text
						if rev := s.observed(e); rev != "" {
							out["rev"], out["topic"] = rev, items[0].Topic
						}
					}
				}
			}
			return out
		}
		return object{"ok": true, "untrusted": true, "hits": items, "partial": found.Partial}
	case "receive":
		var a struct {
			After  uint64  `json:"after"`
			WaitMS *uint32 `json:"wait_ms"`
		}
		if p.Decode(args, &a) != nil {
			return failure(p.ErrInvalid)
		}
		var entries []v.Delivery
		var err error
		if a.WaitMS != nil {
			entries, err = s.Vault.WaitActiveFrom(ctx, s.Access.chat, a.After, 3, time.Duration(*a.WaitMS)*time.Millisecond)
		} else if s.Access.chat != "" {
			entries, err = s.Vault.ReceiveActiveFrom(s.Access.chat, a.After, 3)
		} else {
			entries, err = s.Vault.ReceiveActive(a.After, 3)
		}
		if err != nil {
			return failure(err)
		}
		return s.Access.mailPage(entries)
	default:
		return failure(p.ErrAuth)
	}
}

// A read in another conversation on a shared process cannot authorize a
// modern correction. Read-only hosts need no revision handle.
func (s *Server) revisions() bool {
	return s.perRequest && s.Session == nil && s.allowsAgent("recall") && s.allowsAgent("remember")
}

func (s *Server) observed(e v.Evidence) string {
	if s.revisions() {
		return e.Revision()
	}
	if !s.perRequest && s.Notes != nil {
		s.Notes.view.Observe(e)
	}
	return ""
}

// Work is the sender's declaration. A preview never authorizes a side effect
// or exposes the record, message or reply IDs used by the operator interface.
func (a *Access) mailPage(entries []v.Delivery) object {
	items := []any{}
	reply := object{"ok": true, "untrusted": true}
	var next uint64
	for _, d := range entries[:min(2, len(entries))] {
		next = d.Seq
		if d.ID == "" {
			items = append(items, object{"withheld": true})
			continue
		}
		item := excerpt(d.Text, a.sender(d.From))
		item.Attachments = len(d.Records)
		if w := d.Work; w != nil {
			reply["advisory"] = true
			item.Intent, item.Memory, item.Ref = w.Kind, w.Memory, d.Ref
			switch w.Kind {
			case "notice":
				item.Disposition = "info"
				if d.Answer != nil {
					// The host must check the whole answer against its own
					// question, key, clock and rule before disclosing anything.
					item = preview{From: item.From, Intent: w.Kind, Ref: d.Ref, Disposition: "review", Withheld: true}
				}
			case "request", "proposal", "agree", "decline", "withdraw":
				item.Disposition = "review"
			default:
				// Only the operator can see the command body. Rebuild the
				// preview so that even its length and truncation stay hidden.
				item = preview{From: item.From, Intent: w.Kind, Disposition: "blocked", Withheld: true}
			}
		}
		items = append(items, item)
	}
	reply["messages"] = items
	if len(entries) > 2 || a.chat != "" && len(entries) > 0 {
		reply["next"] = next
	}
	return reply
}
