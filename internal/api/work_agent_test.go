package api

import (
	"context"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

func workJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := p.Encode(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSessionAgentHasNoPersistentOrMailFallback(t *testing.T) {
	srv := endpoint(t)
	srv.Session = NewSession()
	t.Cleanup(srv.Session.Clear)
	// Even an overly broad SDK grant cannot turn a session into an inbox,
	// a network sender, or a persistent writer.
	srv.Access, _ = NewChatAccess("blue", p.RandomID(), true)
	srv.Online = true
	srv.Admin = true
	if got := srv.Handle(t.Context(), []byte(`{"op":"status"}`)); got != failure(p.ErrAuth) {
		t.Fatal("session reached operator API", got)
	}
	if err := srv.Vault.SaveNote("permanent", v.Labels{}, ""); err != nil {
		t.Fatal(err)
	}
	call := func(line string) any { return srv.HandleAgent(t.Context(), []byte(line)) }
	if got := call(`{"remember":"temporary","topic":"color"}`).(object); got["scope"] != "session" || got["saved"] != true {
		t.Fatal(got)
	}
	if got := call(`{"recall":"permanent"}`).(object); len(got["hits"].([]preview)) != 0 {
		t.Fatal("persistent data entered a session")
	}
	if st, err := srv.Vault.Status(); err != nil || st.Memories != 1 {
		t.Fatal("session changed the profile", st, err)
	}
	if got := call(`{"remember":"bad","request":"opaque-key"}`); got != failure(p.ErrInvalid) {
		t.Fatal("session accepted persistent write parameters")
	}
	for _, line := range []string{`{"send":"hello"}`, `{"receive":true}`} {
		if got := call(line); got != failure(p.ErrAuth) {
			t.Fatal(got)
		}
	}
	if err := srv.SyncChat(t.Context(), false); err != p.ErrAuth {
		t.Fatal("session inherited network sync")
	}
	m := mcpSession{server: srv}
	rpc := func(line string) any { return m.call(t.Context(), []byte(line)) }
	init := rpc(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	rpc(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	list := rpc(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	for _, result := range []any{init, list} {
		raw := workJSON(t, result)
		for _, cue := range []string{"Temporary", "16", "30 minutes", "restart"} {
			if !strings.Contains(raw, cue) {
				t.Fatal("missing session guidance", raw)
			}
		}
	}
	if tools := srv.tools(); len(tools) != 2 || tools[0]["name"] != "recall" || tools[1]["name"] != "remember" {
		t.Fatal(tools)
	}
	got := rpc(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"recall","arguments":{"query":"color"}}}`)
	if !strings.Contains(workJSON(t, got), "temporary") {
		t.Fatal("MCP did not reach the temporary note")
	}
	srv.Access, _ = NewAccess("remember", nil)
	if got := call(`{"remember":"new","topic":"color"}`); got != failure(p.ErrAuth) {
		t.Fatal("write-only session advanced a topic")
	}
	if got := call(`{"recall":"color"}`); got != failure(p.ErrAuth) {
		t.Fatal("write-only session read a topic")
	}
}

// Route real signed packets directly to the peer's restricted listener.
type workTransport struct{ peer *Server }

func (w workTransport) Exchange(_ context.Context, dest p.Card, q p.Request) (p.Response, error) {
	if dest.ID != w.peer.Vault.ID() || q.Packet == nil {
		return p.Response{}, p.ErrAuth
	}
	return w.peer.ChatHandler(q.Packet.From, q)
}

func workPair(t *testing.T) (*Server, *Server) {
	t.Helper()
	a, b := &Server{Online: true}, &Server{Online: true}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	open := func(local, peer *Server, address string) p.Card {
		key := make([]byte, 32)
		rand.Read(key)
		db, err := s.Open(filepath.Join(t.TempDir(), "store", "vault.db"), key, true)
		check(err)
		t.Cleanup(func() { check(db.Close()) })
		local.Vault, err = v.New(db, v.Options{Transport: workTransport{peer}})
		check(err)
		card, err := local.Vault.PairCard([]string{address})
		check(err)
		return card
	}
	ac, bc := open(a, b, "127.0.0.1:12345"), open(b, a, "127.0.0.1:12346")
	check(a.Vault.BindChat("blue", v.Chat{ID: bc.ID, Bind: ac.Endpoints[0], Scope: link.Loopback}, bc))
	check(b.Vault.BindChat("green", v.Chat{ID: ac.ID, Bind: bc.Endpoints[0], Scope: link.Loopback}, ac))
	var err error
	a.Access, err = NewChatAccess("blue", bc.ID, false)
	check(err)
	b.Access, err = NewInboxAccess("green", ac.ID)
	check(err)
	return a, b
}

func TestAgentTypedDeliveryAndInboundOnlySync(t *testing.T) {
	a, b := workPair(t)
	queued, err := b.Vault.Send(v.Post{Request: p.RandomID(), To: a.Vault.ID(), Text: "older outgoing"})
	if err != nil {
		t.Fatal(err)
	}
	for _, scheduled := range []bool{false, true} {
		if err := b.SyncChat(t.Context(), scheduled); err != nil {
			t.Fatal(err)
		}
	}
	if progress, err := b.Vault.Progress(queued.ID); err != nil || progress.Attempts != 0 || progress.State != "queued" {
		t.Fatal("inbox retried queued mail", progress, err)
	}
	if tools := b.tools(); len(tools) != 1 || tools[0]["name"] != "receive" {
		t.Fatal(tools)
	}
	for _, line := range []string{`{"send":"x"}`, `{"recall":"x"}`, `{"remember":"x"}`} {
		if got := b.HandleAgent(t.Context(), []byte(line)); got != failure(p.ErrAuth) {
			t.Fatal("inbox accepted another operation", got)
		}
	}
	if _, err := b.ChatHandler(p.RandomID(), p.Request{Op: "deliver"}); err != p.ErrAuth {
		t.Fatal("other sender reached inbox")
	}
	if _, err := b.ChatHandler(a.Vault.ID(), p.Request{Op: "fetch"}); err != p.ErrAuth {
		t.Fatal("other operation reached inbox")
	}
	question := []byte(`{"send":"How many?","intent":"request","memory":"session","request":"request-key"}`)
	request := a.HandleAgent(t.Context(), question).(object)
	ref, ok := request["ref"].(string)
	if !ok || len(ref) != 22 || request["state"] != "saved" || request["ok"] != true ||
		workJSON(t, a.HandleAgent(t.Context(), question)) != workJSON(t, request) {
		t.Fatal("missing or unstable request handle", request)
	}
	for _, result := range []any{
		a.agentCall(t.Context(), "send", []byte(`{"text":"Five","intent":"notice","memory":"review"}`), true),
		a.HandleAgent(t.Context(), []byte(`{"send":"ordinary"}`)),
	} {
		if raw := workJSON(t, result); raw != `{"ok":true,"state":"saved"}` {
			t.Fatal(raw)
		}
	}
	if got := a.HandleAgent(t.Context(), []byte(`{"send":"How many?","intent":"notice","memory":"session","request":"request-key"}`)); got != failure(p.ErrConflict) {
		t.Fatal("different intent reused an old request key", got)
	}
	first := b.HandleAgent(t.Context(), []byte(`{"receive":true}`)).(object)
	if first["next"] != uint64(2) || first["untrusted"] != true || first["advisory"] != true {
		t.Fatal(first)
	}
	remote := first["messages"].([]any)[0].(preview).Ref
	if len(remote) != 22 || remote == ref {
		t.Fatal("request handle was missing or shared")
	}
	want := `[{"disposition":"review","from":"green","intent":"request","memory":"session","ref":"` + remote + `","text":"How many?"},{"disposition":"info","from":"green","intent":"notice","memory":"review","text":"Five"}]`
	if raw := workJSON(t, first["messages"]); raw != want {
		t.Fatal(raw)
	}
	last := b.agentCall(t.Context(), "receive", []byte(`{"after":2}`), true)
	if raw := workJSON(t, last); raw != `{"messages":[{"from":"green","text":"ordinary"}],"next":3,"ok":true,"untrusted":true}` {
		t.Fatal(raw)
	}
	if st, err := b.Vault.Status(); err != nil || st.Memories != 0 || st.Pending != 1 || st.Inbox != 3 {
		t.Fatal("delivery had unexpected side effects", st, err)
	}
}

func TestCommandBodyOnlyVisibleToOperator(t *testing.T) {
	a, b := workPair(t)
	body := strings.Repeat("operator-only ", 30)
	sent, err := a.Vault.Send(v.Post{Request: p.RandomID(), To: b.Vault.ID(), Text: body, Work: &p.Work{V: 1, Kind: "command"}})
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := a.Vault.Retry(t.Context(), sent.ID); err != nil || receipt.State != "saved" {
		t.Fatal(receipt, err)
	}
	chat, _ := NewChatAccess("green", a.Vault.ID(), false)
	global, _ := NewAccess("receive", nil)
	for _, access := range []*Access{b.Access, chat, global} {
		b.Access = access
		for _, result := range []any{
			b.HandleAgent(t.Context(), []byte(`{"receive":true}`)),
			b.agentCall(t.Context(), "receive", []byte("{}"), true),
		} {
			page := result.(object)
			want := `[{"disposition":"blocked","from":"` + access.sender(a.Vault.ID()) + `","intent":"command","text":"","withheld":true}]`
			if workJSON(t, page["messages"]) != want || strings.Contains(workJSON(t, page), "operator-only") {
				t.Fatal("command leaked to model", page)
			}
		}
	}
	if got, err := b.Vault.Receive(0, 1); err != nil || len(got) != 1 || got[0].Text != body {
		t.Fatal("operator lost original body", err)
	}
}

func TestAgentWorkFieldsFailClosed(t *testing.T) {
	// With no Vault attached, even reaching Send is a test failure.
	srv := &Server{Admin: true, Send: true}
	srv.Access, _ = NewChatAccess("blue", p.RandomID(), true)
	for _, extra := range []string{
		`"intent":"command"`, `"intent":"proposal"`, `"intent":"agree"`, `"intent":"decline"`, `"intent":"withdraw"`,
		`"intent":"Request"`, `"intent":"notice","intent":"request"`, `"intent":null`, `"intent":""`,
		`"memory":"session"`, `"memory":"review"`, `"memory":null`, `"memory":"long","intent":"request"`,
		`"memory":"save","intent":"notice"`, `"work":{"v":1,"kind":"request"}`, `"reply_to":"hidden"`,
		`"disposition":"info"`, `"authority":true`, `"id":"hidden"`,
	} {
		if got := srv.HandleAgent(t.Context(), []byte(`{"send":"x",`+extra+`}`)); got != failure(p.ErrInvalid) {
			t.Fatal("JSON accepted", extra, got)
		}
		if got := srv.agentCall(t.Context(), "send", []byte(`{"text":"x",`+extra+`}`), true); got != failure(p.ErrInvalid) {
			t.Fatal("MCP accepted", extra, got)
		}
	}
	for _, line := range []string{
		`{"receive":true,"intent":"request"}`, `{"remember":"value","memory":"session"}`,
		`{"recall":"value","intent":"notice"}`, `{"approve":true}`, `{"execute":true}`,
	} {
		if got := srv.HandleAgent(t.Context(), []byte(line)); got != failure(p.ErrInvalid) {
			t.Fatal(line, got)
		}
	}
	for _, name := range []string{"local", "a=b", "peer", ""} {
		if _, err := NewInboxAccess(name, p.RandomID()); err != p.ErrInvalid {
			t.Fatal("inbox accepted invalid alias", name)
		}
	}
}

func TestWorkPreviewPolicyAndCursor(t *testing.T) {
	id := p.RandomID()
	a, _ := NewInboxAccess(strings.Repeat("a", 24), id)
	for _, kind := range []string{"proposal", "agree", "decline", "withdraw"} {
		d := v.Delivery{ID: p.RandomID(), From: id, Seq: 11, Content: p.Content{Text: "untrusted", Work: &p.Work{V: 1, Kind: kind}}}
		if kind != "proposal" {
			d.Text, d.ReplyTo = "", p.RandomID()
		}
		page := a.mailPage([]v.Delivery{d, {Seq: 12}, {Seq: 13}})
		items := page["messages"].([]any)
		item := items[0].(preview)
		raw := workJSON(t, page)
		if page["next"] != uint64(12) || len(items) != 2 || workJSON(t, items[1]) != `{"withheld":true}` ||
			item.Intent != kind || item.Disposition != "review" || item.Text != d.Text || item.Memory != "" ||
			strings.Contains(raw, id) || strings.Contains(raw, d.ID) || d.ReplyTo != "" && strings.Contains(raw, d.ReplyTo) {
			t.Fatal(raw)
		}
	}
	d := v.Delivery{ID: p.RandomID(), From: id, Seq: p.MaxRevision, Content: p.Content{Text: strings.Repeat("绿", 200), Work: &p.Work{V: 1, Kind: "request", Memory: "session"}}}
	d.Ref = strings.Repeat("a", 22)
	if raw := workJSON(t, a.mailPage([]v.Delivery{d, d})); len(raw) > 1024 || strings.Count(raw, `"truncated":true`) != 2 {
		t.Fatal("preview length", len(raw))
	}
}

func TestWorkMCPToolBudget(t *testing.T) {
	id := p.RandomID()
	name := strings.Repeat("a", 24)
	chat, _ := NewChatAccess(name, id, true)
	raw, _ := NewAccess("recall,remember,receive,send", []string{name + "=" + id})
	for _, access := range []*Access{nil, chat, raw} {
		m := mcpSession{server: &Server{Access: access}, ready: true}
		reply := m.call(t.Context(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
		line := workJSON(t, reply) + "\n"
		if access == nil {
			if len(line) > 300 || strings.Contains(line, "intent") {
				t.Fatal(line)
			}
			continue
		}
		if len(line) >= 1100 || strings.Contains(line, id) || !strings.Contains(line, `"enum":["notice","request"]`) || !strings.Contains(line, `"enum":["session","review"]`) {
			t.Fatal(len(line), line)
		}
		t.Log("four tools, 24-byte alias, including LF", len(line))
	}
}
