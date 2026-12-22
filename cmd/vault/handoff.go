package main

import (
	"context"
	"io"
	"net"
	"time"

	"github.com/qh-work/memory-vault-sync/internal/api"
	"github.com/qh-work/memory-vault-sync/internal/link"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
	v "github.com/qh-work/memory-vault-sync/internal/vault"
)

type handoffInput struct {
	offer *v.Handoff
	query v.HandoffQuery
}

// Read one small value before opening the profile. A prompt cannot switch
// from checking an item to offering a statement on the user's behalf.
func (h *handoffInput) read(ctx context.Context, in io.Reader) error {
	raw, err := readHostInput(ctx, in, 4096, false)
	if err != nil {
		return err
	}
	if h.offer != nil {
		if err := p.Decode([]byte(raw), h.offer); err != nil {
			return err
		}
		_, err := h.offer.Statement()
		return err
	}
	if err := p.Decode([]byte(raw), &h.query); err != nil {
		return err
	}
	return h.query.Validate()
}

// One direct round trip. Do not run generic sync, start relay workers,
// retry the rest of the outbox, or give a model access to the full inbox.
func runHandoff(parent context.Context, db *s.DB, chat v.Chat, name string, h handoffInput, out io.Writer) error {
	if chat.Via != "" {
		return p.ErrOffline
	}
	access, err := api.NewInboxAccess(name, chat.ID)
	if err != nil {
		return err
	}
	transport, err := link.New(db.Identity(), chat.Scope)
	if err != nil {
		return err
	}
	host, err := v.New(db, v.Options{Transport: transport})
	if err != nil {
		return err
	}
	local := api.Server{Vault: host, Access: access, Online: true}
	l, err := net.Listen("tcp", chat.Bind)
	if err != nil {
		return p.ErrBusy
	}
	defer l.Close()
	after, err := host.HandoffStart(chat.ID, h.offer)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_ = transport.Serve(ctx, l, local.ChatHandler)
	}()
	// A committed delivery wakes the reader before its receipt has been
	// flushed. Stop accepting, then drain active handlers before cancelling.
	defer func() { l.Close(); <-stopped }()
	if h.offer != nil {
		if err := output(out, map[string]bool{"ready": true}); err != nil {
			return err
		}
		if err := host.OfferHandoff(ctx, chat.ID, after, *h.offer); err != nil {
			return err
		}
		return output(out, map[string]bool{"delivered": true})
	}
	checked, err := host.CheckHandoff(ctx, chat.ID, after, h.query)
	if err != nil {
		return err
	}
	return output(out, map[string]any{
		"ok": true, "source": name, "verified": true, "untrusted": true, "executable": false,
		"ref": checked.Ref, "handoff": checked.Handoff, "as_of": checked.AsOf, "expires": checked.Expires,
	})
}
