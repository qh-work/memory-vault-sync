package main

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

// demo uses throwaway identities and a real mutually authenticated loopback
// socket. Nothing is sent to an outside peer or an existing user's Vault.
func demo(parent context.Context, w io.Writer, answer bool) error {
	dir, err := os.MkdirTemp("", "vault-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	open := func(name string) (*s.DB, error) {
		key := make([]byte, 32)
		rand.Read(key)
		defer clear(key)
		return s.Open(filepath.Join(dir, name), key, true)
	}
	dbA, err := open("a.db")
	if err != nil {
		return err
	}
	defer dbA.Close()
	dbB, err := open("b.db")
	if err != nil {
		return err
	}
	defer dbB.Close()
	fromLink, err := link.New(dbA.Identity(), link.Loopback)
	if err != nil {
		return err
	}
	toLink, err := link.New(dbB.Identity(), link.Loopback)
	if err != nil {
		return err
	}
	a, err := v.New(dbA, v.Options{Transport: fromLink})
	if err != nil {
		return err
	}
	b, err := v.New(dbB, v.Options{Transport: toLink})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	var servers sync.WaitGroup
	defer func() { cancel(); servers.Wait() }()
	card := func(peer *v.Vault, transport *link.Transport, listen bool) (p.Card, error) {
		if !listen {
			return peer.Card(nil)
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return p.Card{}, err
		}
		servers.Go(func() { transport.Serve(ctx, l, peer.Handle) })
		return peer.Card([]string{l.Addr().String()})
	}
	ca, err := card(a, fromLink, answer)
	if err != nil {
		return err
	}
	cb, err := card(b, toLink, true)
	if err != nil {
		return err
	}
	ab := v.Permissions{Send: true, Share: true}
	ba := v.Permissions{Receive: true, Import: true}
	if answer {
		ab = v.Permissions{Send: true, Receive: true}
		ba = ab
	}
	if err := a.Trust(b.ID(), v.Peer{Card: cb, Allow: ab}, false); err != nil {
		return err
	}
	if err := b.Trust(a.ID(), v.Peer{Card: ca, Allow: ba}, false); err != nil {
		return err
	}
	if answer {
		return demoAnswer(ctx, w, a, b)
	}
	id, err := a.Remember(v.Note{Request: "demo_note", Kind: "decision", Text: "示例项目使用深蓝色。"})
	if err != nil {
		return err
	}
	msg, err := a.Send(v.Post{Request: "demo_send", To: b.ID(), Text: "Please review the palette.", Memories: []string{id}})
	if err != nil {
		return err
	}
	sent, err := a.Retry(ctx, msg.ID)
	if err != nil {
		return err
	}
	if sent.Receipt == nil {
		return p.ErrOffline
	}
	before, err := b.Recall("深蓝色", 1)
	if err != nil {
		return err
	}
	if err := b.Accept(msg.ID, []string{id}); err != nil {
		return err
	}
	after, err := b.Recall("深蓝色", 1)
	if err != nil {
		return err
	}
	if len(before.Hits) != 0 || len(after.Hits) != 1 || after.Hits[0].Record.ID != id {
		return p.ErrCorrupt
	}
	return output(w, map[string]any{"before_approval": len(before.Hits), "after_approval": len(after.Hits),
		"delivery": sent.State, "recall_network": after.NetworkAccessed, "evidence": after.Hits[0].Record.Text})
}

func demoAnswer(ctx context.Context, w io.Writer, buyer, stock *v.Vault) error {
	const question = "What is the upper bound on available blue mugs?"
	const rule = "blue-mugs/available-v3"
	deliver := func(from, to *v.Vault, id string) (v.Delivery, error) {
		sent, err := from.Retry(ctx, id)
		if err != nil {
			return v.Delivery{}, err
		}
		if sent.Receipt == nil {
			return v.Delivery{}, p.ErrOffline
		}
		items, err := to.Receive(0, 1)
		if err != nil {
			return v.Delivery{}, err
		}
		if len(items) != 1 || items[0].ID != id || items[0].From != from.ID() {
			return v.Delivery{}, p.ErrCorrupt
		}
		return items[0], nil
	}
	req, err := buyer.Send(v.Post{Request: "demo_ask", To: stock.ID(), Text: question, Work: &p.Work{V: 1, Kind: "request"}})
	if err != nil {
		return err
	}
	ask, err := deliver(buyer, stock, req.ID)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	reply, err := stock.Answer(v.AnswerArgs{Request: "demo_answer", To: ask.From, ReplyTo: ask.ID, Question: ask.Text,
		Rule: rule, Statement: "available_upper_bound=12", AsOf: now, Expires: now + 300})
	if err != nil {
		return err
	}
	mail, err := deliver(stock, buyer, reply.ID)
	if err != nil {
		return err
	}
	if mail.Answer == nil {
		return p.ErrCorrupt
	}
	verify := func(q string) error {
		return mail.Answer.Verify(stock.ID(), buyer.ID(), req.ID, q, rule, 300, time.Now().Unix())
	}
	if err := verify(question); err != nil {
		return err
	}
	rejected := verify("How many blue mugs are reserved?") == p.ErrAuth
	if !rejected {
		return p.ErrCorrupt
	}
	raw, ok := strings.CutPrefix(mail.Answer.Statement, "available_upper_bound=")
	upper, err := strconv.Atoi(raw)
	if !ok || err != nil || upper < 0 || strconv.Itoa(upper) != raw {
		return p.ErrInvalid
	}
	// An upper bound can rule a quantity out, but never promise delivery.
	need := func(n int) string {
		if n > upper {
			return "ruled_out"
		}
		return "not_guaranteed"
	}
	return output(w, map[string]any{"verified": true, "wrong_question_rejected": rejected,
		"available_upper_bound": upper, "need_12": need(12), "need_13": need(13)})
}
