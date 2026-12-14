package api

import (
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

func TestOnlyHostSignsAndReadsPortableAnswers(t *testing.T) {
	buyer, stock := workPair(t)
	ctx := t.Context()
	request := buyer.HandleAgent(ctx, []byte(`{"send":"Tray size?","intent":"request","request":"request-a"}`)).(object)
	if request["state"] != "saved" {
		t.Fatal("request not delivered")
	}
	page, err := stock.Vault.Receive(0, 1)
	if err != nil || len(page) != 1 {
		t.Fatal("missing request")
	}
	now := time.Now().Unix()
	args := v.AnswerArgs{
		Request: "answer-a", To: buyer.Vault.ID(), ReplyTo: page[0].ID, Question: "Tray size?",
		Rule: "private/size-v1", Statement: "width_mm=40", AsOf: now - 1, Expires: now + 600,
	}
	line := []byte(workJSON(t, object{"op": "answer", "args": args}))
	stock.Send = true
	if got := stock.Handle(ctx, line); got != failure(p.ErrAuth) {
		t.Fatal("send permission could sign an answer")
	}
	stock.Admin = true
	if got := stock.Handle(ctx, []byte(`{"op":"send","args":{"answer":{}}}`)); got != failure(p.ErrInvalid) {
		t.Fatal("ordinary send accepted a caller-supplied answer")
	}
	result := stock.Handle(ctx, line)
	if !result.OK || result.Authority != Authority {
		t.Fatal("operator could not queue answer", result.Error)
	}
	prog := result.Result.(v.Progress)
	if sent, err := stock.Vault.Retry(ctx, prog.ID); err != nil || sent.State != "saved" {
		t.Fatal("answer not delivered", err)
	}
	raw := buyer.Handle(ctx, []byte(`{"op":"receive"}`))
	entries := raw.Result.([]v.Delivery)
	if len(entries) != 1 || entries[0].Answer == nil || entries[0].Answer.Statement != args.Statement {
		t.Fatal("trusted host could not read answer")
	}
	inbox, _ := NewInboxAccess("blue", stock.Vault.ID())
	global, _ := NewAccess("receive", nil)
	for _, access := range []*Access{buyer.Access, inbox, global} {
		buyer.Access = access
		for _, response := range []any{
			buyer.HandleAgent(ctx, []byte(`{"receive":true}`)),
			buyer.agentCall(ctx, "receive", []byte("{}"), true),
		} {
			m := response.(object)
			want := preview{From: access.sender(stock.Vault.ID()), Intent: "notice", Withheld: true,
				Disposition: "review", Ref: request["ref"].(string)}
			if m["untrusted"] != true || m["advisory"] != true || workJSON(t, m["messages"]) != workJSON(t, []preview{want}) {
				t.Fatal("model preview exposed more than the local handle and review status")
			}
		}
	}
}
