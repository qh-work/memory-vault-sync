package link

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

type Scope string

const (
	Loopback Scope = "loopback"
	LAN      Scope = "lan"
	Internet Scope = "internet"
)

// Endpoints are literal IPs. In particular a directory reply must never turn
// an Internet lookup into a connection to a private service or DNS name.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}

func (s Scope) Allows(a netip.Addr) bool {
	if !a.IsValid() || a.Is4In6() || a.Zone() != "" {
		return false
	}
	switch s {
	case Loopback:
		return a.IsLoopback()
	case LAN:
		return a.IsPrivate()
	case Internet:
		if !a.IsGlobalUnicast() || a.IsPrivate() || a.Is6() && a.As16()[0]&0xe0 != 0x20 {
			return false
		}
		for _, network := range special {
			if network.Contains(a) {
				return false
			}
		}
		return true
	}
	return false
}

type Transport struct {
	identity *p.Identity
	certMu   sync.Mutex
	cert     *tls.Certificate
	scope    Scope
}

func New(id *p.Identity, scope Scope) (*Transport, error) {
	switch scope {
	case Loopback, LAN, Internet:
	default:
		return nil, p.ErrInvalid
	}
	c, err := id.Certificate()
	if err != nil {
		return nil, err
	}
	return &Transport{identity: id, cert: &c, scope: scope}, nil
}

// A service may outlive its self-signed certificate. Both TLS roles fetch
// the same immutable certificate at handshake time. Replace the wrapper
// before expiry while preserving the pinned signing keys and peer ID.
func (t *Transport) certificate() (*tls.Certificate, error) {
	t.certMu.Lock()
	defer t.certMu.Unlock()
	now := time.Now()
	if now.Before(t.cert.Leaf.NotBefore) || !now.Add(24*time.Hour).Before(t.cert.Leaf.NotAfter) {
		c, err := t.identity.Certificate()
		if err != nil {
			return nil, err
		}
		t.cert = &c
	}
	return t.cert, nil
}

func (t *Transport) config(expected string) *tls.Config {
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{p.ALPN},
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			id, err := p.PeerID(cs)
			if err != nil || expected != "" && id != expected {
				return p.ErrAuth
			}
			return nil
		},
	}
	if expected == "" {
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return t.certificate() }
	} else {
		// No public CA. VerifyConnection pins both keys before we send a
		// client certificate. AuthenticateTLS then requires both signatures.
		cfg.InsecureSkipVerify = true
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return t.certificate()
		}
	}
	return cfg
}

func (t *Transport) Exchange(ctx context.Context, card p.Card, req p.Request) (p.Response, error) {
	if err := req.Validate(); err != nil {
		return p.Response{}, err
	}
	if err := card.Verify(time.Now().Unix()); err != nil {
		return p.Response{}, err
	}
	var last error = p.ErrOffline
	for _, address := range card.Endpoints {
		addr, err := netip.ParseAddrPort(address)
		if err != nil || !t.scope.Allows(addr.Addr()) {
			last = p.ErrAuth
			continue
		}
		reply, err := t.call(ctx, card.ID, address, req)
		if err == nil {
			if req.Op == "join" && reply.Router != nil && (len(reply.Router.Endpoints) != 1 || reply.Router.Endpoints[0] != address) {
				return p.Response{}, p.ErrAuth
			}
			return reply, nil
		}
		if ctx.Err() != nil {
			return p.Response{}, p.ErrOffline
		}
		last = err
	}
	return p.Response{}, last
}
func (t *Transport) call(parent context.Context, id, address string, req p.Request) (p.Response, error) {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	var dialer net.Dialer
	if req.Op == "pair" {
		if len(req.Card.Endpoints) != 1 {
			return p.Response{}, p.ErrInvalid
		}
		ep, err := netip.ParseAddrPort(req.Card.Endpoints[0])
		if err != nil || !t.scope.Allows(ep.Addr()) {
			return p.Response{}, p.ErrAuth
		}
		dialer.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(ep.Addr(), 0))
	}
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return p.Response{}, p.ErrOffline
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return p.Response{}, p.ErrOffline
	}
	conn := tls.Client(raw, t.config(id))
	if err := conn.HandshakeContext(ctx); err != nil {
		if errors.Is(err, p.ErrAuth) {
			return p.Response{}, p.ErrAuth
		}
		return p.Response{}, p.ErrOffline
	}
	if _, err := t.identity.AuthenticateTLS(conn, id); err != nil {
		return p.Response{}, err
	}
	if err := writeFrame(conn, req); err != nil {
		return p.Response{}, p.ErrOffline
	}
	var reply p.Response
	if err := readFrame(conn, &reply); err != nil {
		return p.Response{}, p.ErrOffline
	}
	return reply, nil
}

type Handler func(peer string, req p.Request) (p.Response, error)

// Serve only accepts on a caller-provided listener. Slow connections occupy a
// bounded slot until the same deadline that includes TLS and body reads.
func (t *Transport) Serve(ctx context.Context, l net.Listener, handle Handler) error {
	return t.serve(ctx, l, handle, nil)
}

// ServeInvite is used only by a running host invite command. A successful
// transaction consumes the invitation even when writing the reply fails.
// Wait for the reply before cancelling the listener and draining workers.
func (t *Transport) ServeInvite(parent context.Context, l net.Listener, accept func(string, string, p.Card) error) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var mu sync.Mutex
	var used bool
	handle := func(peer string, r p.Request) (p.Response, error) {
		if r.Op != "pair" || r.Card.ID != peer {
			return p.Response{}, p.ErrAuth
		}
		mu.Lock()
		defer mu.Unlock()
		if used || ctx.Err() != nil {
			return p.Response{}, p.ErrAuth
		}
		if err := accept(peer, r.ID, *r.Card); err != nil {
			return p.Response{}, err
		}
		used = true
		return p.Response{Admitted: true}, nil
	}
	result := make(chan error, 1)
	err := t.serve(ctx, l, handle, func(err error) {
		if err != nil {
			err = p.ErrOffline
		}
		result <- err
		cancel()
	})
	select {
	case outcome := <-result:
		return outcome
	default:
		if err != nil {
			return err
		}
		return p.ErrExpired
	}
}

func (t *Transport) serve(ctx context.Context, l net.Listener, handle Handler, finish func(error)) error {
	cfg := t.config("")
	var workers sync.WaitGroup
	defer workers.Wait()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	slots := make(chan struct{}, 64)
	var mu sync.Mutex
	active := make(map[netip.Addr]int)
	for {
		raw, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		addr, err := netip.ParseAddrPort(raw.RemoteAddr().String())
		if err != nil || !t.scope.Allows(addr.Addr().Unmap()) {
			raw.Close()
			continue
		}
		ip := addr.Addr().Unmap()
		select {
		case slots <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		mu.Lock()
		if active[ip] >= 12 {
			mu.Unlock()
			<-slots
			raw.Close()
			continue
		}
		active[ip]++
		mu.Unlock()
		workers.Go(func() {
			defer func() {
				raw.Close()
				mu.Lock()
				active[ip]--
				if active[ip] == 0 {
					delete(active, ip)
				}
				mu.Unlock()
				<-slots
			}()
			stop := context.AfterFunc(ctx, func() { raw.Close() })
			defer stop()
			deadline := time.Now().Add(5 * time.Second)
			if raw.SetDeadline(deadline) != nil {
				return
			}
			conn := tls.Server(raw, cfg)
			if conn.HandshakeContext(ctx) != nil {
				return
			}
			peer, err := t.identity.AuthenticateTLS(conn, "")
			if err != nil {
				return
			}
			var req p.Request
			if readFrame(conn, &req) != nil || req.Validate() != nil {
				return
			}
			// A volunteer can advertise only the address it connected from.
			// Never dial back in response to an inbound request.
			if req.Op == "join" || req.Op == "pair" {
				if len(req.Card.Endpoints) != 1 {
					return
				}
				advertised, err := netip.ParseAddrPort(req.Card.Endpoints[0])
				if err != nil || advertised.Addr() != ip {
					return
				}
			}
			if req.Op == "deliver" {
				// A committed inbox row can wake the last local reader before
				// its signed receipt is written. Only an already authenticated,
				// fully read delivery may finish its reply on shutdown.
				if !stop() || ctx.Err() != nil {
					return
				}
				defer context.AfterFunc(ctx, func() {
					by := time.Now().Add(250 * time.Millisecond)
					if by.Before(deadline) && raw.SetWriteDeadline(by) != nil {
						raw.Close()
					}
				})()
			}
			reply, err := handle(peer, req)
			if err != nil {
				reply = p.Response{Error: p.Code(err)}
			}
			writeErr := writeFrame(conn, reply)
			if finish != nil && err == nil {
				finish(writeErr)
			}
		})
	}
}
