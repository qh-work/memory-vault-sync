package api

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

func endpoint(t *testing.T) *Server {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	db, err := s.Open(filepath.Join(t.TempDir(), "db", "vault.db"), key, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	vault, err := v.New(db, v.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Vault: vault}
}
func TestRequestBoundaries(t *testing.T) {
	srv := endpoint(t)
	for _, op := range []string{"card", "peer", "trust", "lane", "revoke", "consume", "forget", "cancel", "sharing", "accept", "lookup", "announce", "join", "refresh", "sweep", "send", "retry"} {
		msg := srv.Handle(t.Context(), []byte(`{"op":"`+op+`","args":{}}`))
		if msg.OK || msg.Error != "unauthorized" || msg.Authority != Authority {
			t.Fatalf("agent reached %s: %+v", op, msg)
		}
	}
	for _, raw := range []string{`{"op":"status","op":"trust"}`, `{"op":"status","args":null}`, `{"op":"status","args":{"_meta":1}}`, `{"op":"status","args":[]}`, `{"Op":"status"}`} {
		if r := srv.Handle(t.Context(), []byte(raw)); r.OK || r.Error != "invalid" {
			t.Fatalf("accepted invalid input %s", raw)
		}
	}
	srv.Send = true
	if r := srv.Handle(t.Context(), []byte(`{"op":"send","args":{"memories":["admin-only"]}}`)); r.Error != "unauthorized" {
		t.Fatal("agent attached records")
	}
	var output bytes.Buffer
	err := srv.Serve(t.Context(), strings.NewReader(strings.Repeat("x", MaxLine+1)), &output, false)
	if err != p.ErrInvalid || output.Len() != 0 {
		t.Fatal("framing was not closed")
	}
}

func TestMCPIsolationEvenWithOperatorServer(t *testing.T) {
	srv := endpoint(t)
	srv.Admin = true
	srv.Online = true
	srv.Send = true
	srv.Access, _ = NewAccess("recall,remember,receive,send", []string{"blue=" + p.RandomID()})
	m := mcpSession{server: srv}
	call := func(input string) object {
		t.Helper()
		res := m.call(t.Context(), []byte(input))
		if res == nil {
			return nil
		}
		return res.(object)
	}
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if call(list)["error"] == nil {
		t.Fatal("premature dispatch")
	}
	if call(`{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"future","capabilities":{},"clientInfo":{}}}`)["result"] == nil {
		t.Fatal("handshake")
	}
	if call(`{"jsonrpc":"2.0","method":"notifications/initialized"}`) != nil {
		t.Fatal("notification reply")
	}
	tools := call(list)["result"].(object)["tools"].([]object)
	if len(tools) != 4 {
		t.Fatal("unexpected tools")
	}
	for _, op := range []string{"card", "accept", "trust", "forget", "consume", "refresh", "retry", "lane", "cancel", "lookup"} {
		if call(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + op + `","arguments":{}}}`)["error"] == nil {
			t.Fatal("allowed", op)
		}
	}
	send := call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send","arguments":{"memories":["unapproved"]}}}`)
	if send["result"].(object)["isError"] != true {
		t.Fatal("MCP inherited admin privileges")
	}
	if call(`{"jsonrpc":"2.0","method":"x","id":{}}`)["error"] == nil {
		t.Fatal("invalid message id")
	}
	var out bytes.Buffer
	err := srv.Serve(t.Context(), strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"ping"}`), &out, true)
	if err != nil || !json.Valid(out.Bytes()) {
		t.Fatal("ping failed")
	}
}

func TestOnlyOperatorCanRenewOwnCard(t *testing.T) {
	srv := endpoint(t)
	ctx := t.Context()
	renew := []byte(`{"op":"card","args":{"renew":true}}`)
	if r := srv.Handle(ctx, renew); r.OK || r.Error != "unauthorized" {
		t.Fatalf("agent could renew a card: %v", r.Error)
	}
	srv.Admin = true
	for _, raw := range []string{`{"op":"card","args":{"revision":7}}`, `{"op":"card","args":{"renew":"yes"}}`} {
		if r := srv.Handle(ctx, []byte(raw)); r.OK || r.Error != "invalid" {
			t.Fatal("accepted invalid renewal request")
		}
	}
	card := func(line []byte) p.Card {
		t.Helper()
		r := srv.Handle(ctx, line)
		c, ok := r.Result.(p.Card)
		if !r.OK || !ok {
			t.Fatalf("issuing card: %v", r.Error)
		}
		return c
	}
	read := []byte(`{"op":"card"}`)
	first := card(read)
	if !card(read).SameAddress(first) {
		t.Fatal("ordinary read rotated a fresh card")
	}
	next := card(renew)
	if next.Revision <= first.Revision || next.Replaces(first) != nil ||
		!card(read).SameAddress(next) {
		t.Fatal("explicit renewal did not advance and persist the revision")
	}
}
