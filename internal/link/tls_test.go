package link

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func endpoint(t *testing.T) (*p.Identity, *Transport) {
	t.Helper()
	seed := make([]byte, 32)
	rand.Read(seed)
	i, err := p.NewIdentity(seed)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := New(i, Loopback)
	if err != nil {
		t.Fatal(err)
	}
	return i, transport
}
func TestTLSAuthenticationAndScope(t *testing.T) {
	caller, a := endpoint(t)
	server, b := endpoint(t)
	wrong, _ := endpoint(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var calls atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- b.Serve(ctx, listener, func(id string, r p.Request) (p.Response, error) {
			calls.Add(1)
			if id != caller.ID || r.Op != "find" {
				return p.Response{}, p.ErrAuth
			}
			return p.Response{Stored: true}, nil
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	dest := listener.Addr().String()
	card, err := server.Card([]string{dest}, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req := p.Request{Op: "find", ID: wrong.ID}
	response, err := a.Exchange(ctx, card, req)
	if err != nil || !response.Stored || calls.Load() != 1 {
		t.Fatal("mutual authentication failed", err)
	}
	fake, _ := wrong.Card([]string{dest}, 1, time.Now())
	if _, err := a.Exchange(ctx, fake, req); err != p.ErrAuth {
		t.Fatal("unpinned peer", err)
	}
	other, _ := server.Card([]string{"192.168.2.1:7000"}, 1, time.Now())
	if _, err := a.Exchange(ctx, other, req); err != p.ErrAuth {
		t.Fatal("crossed scope")
	}
	conn, err := net.Dial("tcp", dest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write([]byte("malformed")); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if calls.Load() != 1 {
		t.Fatal("opened unauthenticated request")
	}
}
func TestAddressScope(t *testing.T) {
	for _, test := range []struct {
		ip    string
		scope Scope
	}{
		{"127.0.0.1", Loopback}, {"::1", Loopback}, {"192.168.0.2", LAN}, {"fc00::1", LAN},
		{"100.64.0.1", ""}, {"169.254.169.254", ""}, {"203.0.113.10", ""}, {"::ffff:127.0.0.1", ""},
		{"8.8.8.8", Internet}, {"2606:4700:4700::1111", Internet}, {"fe80::10", ""}, {"192.0.2.8", ""},
	} {
		for _, scope := range []Scope{LAN, Loopback, Internet} {
			if scope.Allows(netip.MustParseAddr(test.ip)) != (test.scope == scope) {
				t.Error(test.ip, scope)
			}
		}
	}
}

func TestFrameBounds(t *testing.T) {
	for _, size := range []uint32{0, 1, p.MaxFrame + 1, ^uint32(0)} {
		b := binary.BigEndian.AppendUint32(nil, size)
		if err := readFrame(bytes.NewReader(b), new(p.Request)); err == nil {
			t.Fatal("malformed size")
		}
	}
	var buf bytes.Buffer
	q := p.Request{Op: "find", ID: p.RandomID()}
	if err := writeFrame(&buf, q); err != nil {
		t.Fatal(err)
	}
	var got p.Request
	if err := readFrame(&buf, &got); err != nil || got != q {
		t.Fatal("roundtrip failure")
	}
}
