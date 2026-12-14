package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"os"
	"testing"
	"testing/iotest"
	"time"
)

func TestHybridCertificate(t *testing.T) {
	id := newID(t)
	cert, err := id.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	cs := tls.ConnectionState{
		Version: tls.VersionTLS13, NegotiatedProtocol: "memory-vault/2",
		CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{cert.Leaf},
	}
	if got, err := PeerID(cs); err != nil || got != id.ID {
		t.Fatalf("certificate commitment = %q, %v", got, err)
	}
	for name, change := range map[string]func(*tls.ConnectionState){
		"resumed":   func(s *tls.ConnectionState) { s.DidResume = true },
		"legacy":    func(s *tls.ConnectionState) { s.NegotiatedProtocol = "memory-vault/1" },
		"TLS 1.2":   func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"classical": func(s *tls.ConnectionState) { s.CurveID = tls.X25519 },
		"no cert":   func(s *tls.ConnectionState) { s.PeerCertificates = nil },
		"chain":     func(s *tls.ConnectionState) { s.PeerCertificates = append(s.PeerCertificates, cert.Leaf) },
	} {
		bad := cs
		change(&bad)
		if _, err := PeerID(bad); err != ErrAuth {
			t.Error("accepted", name)
		}
	}
	var alt pkix.Extension
	for _, ext := range cert.Leaf.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 72}) {
			alt = ext
		}
	}
	if len(alt.Value) == 0 || alt.Critical {
		t.Fatal("missing noncritical subjectAltPublicKeyInfo")
	}
	weak, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	weakDER, err := x509.MarshalPKIXPublicKey(weak.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*x509.Certificate){
		"expired":      func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Hour) },
		"future":       func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) },
		"bad selfsig":  func(c *x509.Certificate) { c.Signature = nil },
		"missing":      func(c *x509.Certificate) { c.Extensions = nil },
		"duplicate":    func(c *x509.Certificate) { c.Extensions = []pkix.Extension{alt, alt} },
		"critical":     func(c *x509.Certificate) { c.Extensions[0].Critical = true },
		"malformed":    func(c *x509.Certificate) { c.Extensions[0].Value = alt.Value[1:] },
		"ML-DSA-44":    func(c *x509.Certificate) { c.Extensions[0].Value = weakDER },
		"Ed25519 only": func(c *x509.Certificate) { c.Extensions[0].Value = c.RawSubjectPublicKeyInfo },
	} {
		c := *cert.Leaf
		c.Extensions = []pkix.Extension{alt}
		change(&c)
		cs.PeerCertificates[0] = &c
		if _, err := PeerID(cs); err != ErrAuth {
			t.Error("accepted", name)
		}
	}
}

func TestTLSProofBinding(t *testing.T) {
	client, server := newID(t), newID(t)
	b := tlsBinding{Client: client.ID, Server: server.ID, Exporter: make([]byte, 32)}
	var buf bytes.Buffer
	if err := client.writeTLSProof(&buf, "tls-client", b); err != nil {
		t.Fatal("signing proof", err)
	}
	proof := buf.Bytes()
	check := func(raw []byte, role string, b tlsBinding) error {
		return readTLSProof(bytes.NewReader(raw), client.ID, role, b)
	}
	if check(proof, "tls-client", b) != nil || check(proof, "tls-server", b) != ErrAuth {
		t.Fatal("wrong role binding")
	}
	for _, other := range []tlsBinding{
		{Client: RandomID(), Server: b.Server, Exporter: b.Exporter},
		{Client: b.Client, Server: RandomID(), Exporter: b.Exporter},
		{Client: b.Client, Server: b.Server, Exporter: bytes.Repeat([]byte{1}, 32)},
	} {
		if check(proof, "tls-client", other) != ErrAuth {
			t.Fatal("accepted a different binding")
		}
	}
	for _, offset := range []int{4, 4 + publicSize, len(proof) - 1} {
		bad := bytes.Clone(proof)
		bad[offset] ^= 1
		if check(bad, "tls-client", b) != ErrAuth {
			t.Fatal("accepted modified proof at byte", offset)
		}
	}
	for _, size := range []uint32{0, 64, SignatureSize - 1, SignatureSize + 1, ^uint32(0)} {
		bad := bytes.Clone(proof)
		binary.BigEndian.PutUint32(bad, size)
		if check(bad, "tls-client", b) != ErrAuth {
			t.Fatal("accepted invalid proof length", size)
		}
	}
	for _, n := range []int{0, 3, 4, len(proof) - 1} {
		if err := check(proof[:n], "tls-client", b); err != ErrOffline {
			t.Fatal("interrupted proof of length", n, err)
		}
	}
	if err := readTLSProof(iotest.ErrReader(os.ErrDeadlineExceeded), client.ID, "tls-client", b); err != ErrOffline {
		t.Fatal("proof read timeout", err)
	}
	r, w := io.Pipe()
	r.Close()
	defer w.Close()
	if err := client.writeTLSProof(w, "tls-client", b); err != ErrOffline {
		t.Fatal("interrupted proof write", err)
	}
}
