package link

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestOneListenerAcceptsOneInvitation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	server, transport := endpoint(t)
	client, caller := endpoint(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	now := time.Now()
	inviter, _ := server.Card([]string{listener.Addr().String()}, 1, now)
	responder, _ := client.Card([]string{"127.0.0.1:7253"}, 1, now)
	proof := p.RandomID()
	var commits atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- transport.ServeInvite(ctx, listener, func(id, secret string, c p.Card) error {
			if id != client.ID || c.ID != id || secret != proof || c.Verify(now.Unix()) != nil {
				return p.ErrAuth
			}
			commits.Add(1)
			return nil
		})
	}()
	for _, bad := range []p.Request{
		{Op: "fetch"}, {Op: "pair", Card: &inviter, ID: proof}, {Op: "pair", Card: &responder, ID: p.RandomID()},
	} {
		result, err := caller.Exchange(ctx, inviter, bad)
		if err == nil && (result.Admitted || result.Error != "unauthorized") {
			t.Fatal("invalid request succeeded")
		}
	}
	req := p.Request{Op: "pair", Card: &responder, ID: proof}
	var successes atomic.Int32
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			r, err := caller.Exchange(ctx, inviter, req)
			if err == nil && r.Admitted {
				successes.Add(1)
			}
		})
	}
	group.Wait()
	if err := <-done; err != nil || commits.Load() != 1 || successes.Load() != 1 {
		t.Fatalf("expected one commit and one ack, got %d and %d, %v", commits.Load(), successes.Load(), err)
	}
}
