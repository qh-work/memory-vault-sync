package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func tlsListener(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	if err := l.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestRejectTLSDowngrade(t *testing.T) {
	_, caller := endpoint(t)
	server, listener := endpoint(t)
	for _, cfg := range []*tls.Config{caller.config(server.ID), listener.config("")} {
		if !cfg.SessionTicketsDisabled || cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 ||
			len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 ||
			len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "memory-vault/2" {
			t.Fatal("unexpected TLS configuration")
		}
	}
	// Issue a valid self-signed certificate with the client's actual Ed25519
	// key, but omit the ML-DSA public key.
	key := caller.cert.PrivateKey.(ed25519.PrivateKey)
	leaf := caller.cert.Leaf
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*tls.Config){
		"classical only": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} },
		"old ALPN":       func(c *tls.Config) { c.NextProtos = []string{"memory-vault/1"} },
		"no ALPN":        func(c *tls.Config) { c.NextProtos = nil },
		"no certificate": func(c *tls.Config) { c.GetClientCertificate = nil },
		"Ed25519 only": func(c *tls.Config) {
			c.GetClientCertificate = nil
			c.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := tlsListener(t)
			config := caller.config(server.ID)
			config.VerifyConnection = nil // Only the server enforces the policy.
			change(config)
			done := make(chan error, 1)
			go func() {
				raw, err := l.Accept()
				if err == nil {
					defer raw.Close()
					raw.SetDeadline(time.Now().Add(4 * time.Second))
					err = tls.Server(raw, listener.config("")).HandshakeContext(t.Context())
				}
				done <- err
			}()
			conn, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			// In TLS 1.3 the client can return success before the server
			// has inspected its certificate. Check the server's outcome.
			_ = tls.Client(conn, config).HandshakeContext(t.Context())
			if err := <-done; err == nil {
				t.Fatal("server accepted downgrade")
			}
		})
	}
}

func expectClosed(t *testing.T, conn *tls.Conn) {
	t.Helper()
	var first [1]byte
	n, err := conn.Read(first[:])
	if n != 0 || err == nil {
		t.Fatal("peer released data before mutual authentication")
	}
	if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("peer did not close after bad proof")
	}
}

// Independently reconstruct the signed message from the TLS session. An
// identical error in both ends of AuthenticateTLS must not pass this check.
func checkClientProof(t *testing.T, cs tls.ConnectionState, client, server string, sig []byte) {
	t.Helper()
	exporter, err := cs.ExportKeyingMaterial("EXPORTER-memory-vault/2", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	value, err := p.Encode(map[string]any{"client": client, "server": server, "exporter": exporter})
	if err != nil {
		t.Fatal(err)
	}
	message := append([]byte("memory-vault/2\x00tls-client\x00"), value...)
	const publicEnd = ed25519.PublicKeySize + 1952
	const edEnd = publicEnd + ed25519.SignatureSize
	if p.Digest(append([]byte("memory-vault/2\x00identity\x00"), sig[:publicEnd]...)) != client ||
		!ed25519.Verify(sig[:ed25519.PublicKeySize], message, sig[publicEnd:edEnd]) {
		t.Fatal("invalid client commitment or Ed25519 proof")
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), sig[ed25519.PublicKeySize:publicEnd])
	if err != nil || mldsa.Verify(key, message, sig[edEnd:], nil) != nil {
		t.Fatal("invalid client ML-DSA-65 proof")
	}
}

func TestMutualProofBeforeRPC(t *testing.T) {
	client, caller := endpoint(t)
	server, transport := endpoint(t)
	req := p.Request{Op: "fetch"}
	var rpc, response bytes.Buffer
	if writeFrame(&rpc, req) != nil || writeFrame(&response, p.Response{Stored: true}) != nil {
		t.Fatal("encoding RPC")
	}

	// A server with the correct certificate must still supply a fresh
	// server proof. Try jumping to a reply and reflecting the client's proof.
	var captured [4 + p.SignatureSize]byte
	for _, scenario := range []string{"missing", "reflected", "interrupted"} {
		l := tlsListener(t)
		card, err := server.Card([]string{l.Addr().String()}, 1, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := caller.Exchange(t.Context(), card, req)
			done <- err
		}()
		raw, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(4 * time.Second))
		conn := tls.Server(raw, transport.config(""))
		if _, err := io.ReadFull(conn, captured[:]); err != nil || binary.BigEndian.Uint32(captured[:]) != p.SignatureSize {
			t.Fatal("expected fixed-width client proof", err)
		}
		checkClientProof(t, conn.ConnectionState(), client.ID, server.ID, captured[4:])
		reply := response.Bytes()
		want := p.ErrAuth
		switch scenario {
		case "reflected":
			reply = append(captured[:], reply...)
		case "interrupted":
			// A valid size followed by a broken connection leaves the
			// proof unverifiable. The caller may try an authorized relay.
			reply = captured[:32]
			want = p.ErrOffline
		}
		if _, err := conn.Write(reply); err != nil {
			t.Fatal(err)
		}
		if scenario == "interrupted" {
			if err := conn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		expectClosed(t, conn)
		if err := <-done; err != want {
			t.Fatalf("%s server proof returned %v, want %v", scenario, err, want)
		}
	}

	// Replay the captured proof to the same server over a new TLS channel.
	// No proof, malformed framing and a replay must all stop before the
	// server releases its own proof or dispatches the appended request.
	l := tlsListener(t)
	ctx, cancel := context.WithCancel(t.Context())
	var calls atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- transport.Serve(ctx, l, func(_ string, _ p.Request) (p.Response, error) {
			calls.Add(1)
			return p.Response{Stored: true}, nil
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil || calls.Load() != 0 {
			t.Error("unauthenticated handler calls", calls.Load(), err)
		}
	}()
	for name, proof := range map[string][]byte{
		"missing": nil, "oversized": {255, 255, 255, 255}, "replayed": captured[:],
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(4 * time.Second))
			conn := tls.Client(raw, caller.config(server.ID))
			if _, err := conn.Write(append(proof, rpc.Bytes()...)); err != nil {
				t.Fatal(err)
			}
			expectClosed(t, conn)
		})
	}
}

func TestLongRunningTransportRefreshesCertificate(t *testing.T) {
	identity, host := endpoint(t)
	server := host.config("")
	client := host.config(identity.ID)
	old := host.cert
	// Only the cache clock check sees this near-expiry leaf. All signatures,
	// including the proof of possession in normal sessions, remain real.
	stale := *old
	leaf := *old.Leaf
	leaf.NotAfter = time.Now().Add(12 * time.Hour)
	stale.Leaf = &leaf
	host.cert = &stale
	type result struct {
		cert *tls.Certificate
		err  error
	}
	results := make(chan result, 16)
	for n := range cap(results) {
		go func() {
			var r result
			if n%2 == 0 {
				r.cert, r.err = server.GetCertificate(nil)
			} else {
				r.cert, r.err = client.GetClientCertificate(nil)
			}
			results <- r
		}()
	}
	var renewed *tls.Certificate
	for range cap(results) {
		r := <-results
		if r.err != nil || r.cert == nil || r.cert == &stale || r.cert == old ||
			!r.cert.Leaf.NotAfter.After(time.Now().Add(24*time.Hour)) {
			t.Fatalf("expired certificate left in service: %v", r.err)
		}
		if renewed != nil && renewed != r.cert {
			t.Fatal("concurrent handshakes did not reuse one certificate")
		}
		renewed = r.cert
	}
	for _, cert := range []*tls.Certificate{old, renewed} {
		state := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768,
			NegotiatedProtocol: p.ALPN, PeerCertificates: []*x509.Certificate{cert.Leaf}}
		if id, err := p.PeerID(state); err != nil || id != identity.ID {
			t.Fatal("certificate refresh changed peer identity")
		}
	}
}
