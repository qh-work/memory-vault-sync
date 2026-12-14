package link

import (
	"context"
	"net"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// Pause a delivery until cancellation has actually reached its connection.
// This makes a reader exiting on the first inbox event reproducible.
type deliveryListener struct {
	net.Listener
	signal chan time.Time
}

func (l deliveryListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return deliveryConn{c, l.signal}, nil
}

type deliveryConn struct {
	net.Conn
	signal chan time.Time
}

func (c deliveryConn) SetWriteDeadline(d time.Time) error {
	err := c.Conn.SetWriteDeadline(d)
	select {
	case c.signal <- d:
	default:
	}
	return err
}

func (c deliveryConn) Close() error {
	err := c.Conn.Close()
	select {
	case c.signal <- time.Time{}:
	default:
	}
	return err
}

func TestDeliveryCanFinishReceiptOnShutdown(t *testing.T) {
	a, client := endpoint(t)
	b, server := endpoint(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	now := time.Now()
	card, err := b.Card([]string{listener.Addr().String()}, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := a.Seal(card, p.Content{Text: "draft"}, 120, now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan time.Time, 1)
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(ctx, deliveryListener{listener, ready}, func(peer string, r p.Request) (p.Response, error) {
			if peer != a.ID || r.Op != "deliver" || r.Packet.ID() != packet.ID() {
				return p.Response{}, p.ErrAuth
			}
			receipt, err := b.Receipt(*r.Packet, now.Unix())
			if err != nil {
				return p.Response{}, err
			}
			cancel()
			select {
			case by := <-ready:
				if by.IsZero() || by.After(time.Now().Add(time.Second)) {
					return p.Response{}, p.ErrOffline
				}
			case <-time.After(2 * time.Second):
				return p.Response{}, p.ErrOffline
			}
			return p.Response{Receipt: &receipt}, nil
		})
	}()
	got, err := client.Exchange(t.Context(), card, p.Request{Op: "deliver", Packet: &packet})
	if err != nil || got.Receipt == nil || got.Receipt.Verify(packet.ID(), packet.Header, now.Unix()) != nil {
		t.Fatal("missing signed receipt after local reader exited", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
