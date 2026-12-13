package main

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"

	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

// demo uses throwaway identities and a real mutually authenticated loopback
// socket. Nothing is sent to an outside peer or an existing user's Vault.
func demo(parent context.Context, w io.Writer) error {
	dir, err := os.MkdirTemp("", "vault-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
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
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- toLink.Serve(ctx, l, b.Handle) }()
	defer func() { cancel(); <-done }()
	ca, err := a.Card(nil)
	if err != nil {
		return err
	}
	cb, err := b.Card([]string{l.Addr().String()})
	if err != nil {
		return err
	}
	if err := a.Trust(b.ID(), v.Peer{Card: cb, Allow: v.Permissions{Send: true, Share: true}}, false); err != nil {
		return err
	}
	if err := b.Trust(a.ID(), v.Peer{Card: ca, Allow: v.Permissions{Receive: true, Import: true}}, false); err != nil {
		return err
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
