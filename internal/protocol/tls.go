package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"time"
)

// X.509 subjectAltPublicKeyInfo carries a DER SubjectPublicKeyInfo.
var subjectAltPublicKeyInfo = asn1.ObjectIdentifier{2, 5, 29, 72}

// Certificate binds the ML-DSA-65 public key to the Ed25519 TLS certificate.
// The peer still needs both private keys to complete AuthenticateTLS.
func (i *Identity) Certificate() (tls.Certificate, error) {
	if i == nil || i.pq == nil || len(i.public) != publicSize || len(i.signing) != ed25519.PrivateKeySize {
		return tls.Certificate{}, ErrInvalid
	}
	ed, pq := i.signing.Public().(ed25519.PublicKey), i.pq.PublicKey()
	if pq.Parameters() != mldsa.MLDSA65() || !bytes.Equal(i.public[:ed25519.PublicKeySize], ed) ||
		!bytes.Equal(i.public[ed25519.PublicKeySize:], pq.Bytes()) || identityID(i.public) != i.ID {
		return tls.Certificate{}, ErrInvalid
	}
	alt, err := x509.MarshalPKIXPublicKey(pq)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{{Id: subjectAltPublicKeyInfo, Value: alt}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, ed, i.signing)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: i.signing, Leaf: leaf}, nil
}

// PeerID checks the TLS parameters and the *claimed* hybrid identity for
// early pinning in VerifyConnection. Only AuthenticateTLS authenticates it.
func PeerID(cs tls.ConnectionState) (string, error) {
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 || cs.DidResume ||
		cs.NegotiatedProtocol != ALPN || len(cs.PeerCertificates) != 1 || cs.PeerCertificates[0] == nil {
		return "", ErrAuth
	}
	c := cs.PeerCertificates[0]
	now := time.Now()
	k, ok := c.PublicKey.(ed25519.PublicKey)
	if !ok || len(k) != ed25519.PublicKeySize || c.SignatureAlgorithm != x509.PureEd25519 ||
		now.Before(c.NotBefore) || now.After(c.NotAfter) || len(c.UnhandledCriticalExtensions) != 0 ||
		c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		return "", ErrAuth
	}
	var alt []byte
	for _, ext := range c.Extensions {
		if ext.Id.Equal(subjectAltPublicKeyInfo) {
			// A DER ML-DSA-65 SPKI occupies 1,974 bytes. Check the
			// size before handing a peer-supplied key to the parser.
			if ext.Critical || alt != nil || len(ext.Value) != 1974 {
				return "", ErrAuth
			}
			alt = ext.Value
		}
	}
	key, err := x509.ParsePKIXPublicKey(alt)
	pq, ok := key.(*mldsa.PublicKey)
	if err != nil || !ok || pq.Parameters() != mldsa.MLDSA65() {
		return "", ErrAuth
	}
	canonical, err := x509.MarshalPKIXPublicKey(pq)
	if err != nil || !bytes.Equal(alt, canonical) {
		return "", ErrAuth
	}
	return identityID(append(bytes.Clone(k), pq.Bytes()...)), nil
}

type tlsBinding struct {
	Client   string `json:"client"`
	Server   string `json:"server"`
	Exporter []byte `json:"exporter"`
}

// AuthenticateTLS runs once after the handshake, before any RPC. The client
// pins expected and proves possession first. The listener passes "" and
// replies only after verifying the client. The TLS exporter is never sent.
func (i *Identity) AuthenticateTLS(conn *tls.Conn, expected string) (string, error) {
	cs := conn.ConnectionState()
	if !cs.HandshakeComplete || len(cs.LocalCertificate) != 1 {
		return "", ErrAuth
	}
	peer, err := PeerID(cs)
	if err != nil || expected != "" && peer != expected {
		return "", ErrAuth
	}
	exporter, err := cs.ExportKeyingMaterial("EXPORTER-"+ALPN, nil, 32)
	if err != nil {
		return "", ErrAuth
	}
	if expected == "" {
		b := tlsBinding{Client: peer, Server: i.ID, Exporter: exporter}
		if err := readTLSProof(conn, peer, "tls-client", b); err != nil {
			return "", err
		}
		err = i.writeTLSProof(conn, "tls-server", b)
	} else {
		b := tlsBinding{Client: i.ID, Server: peer, Exporter: exporter}
		if err := i.writeTLSProof(conn, "tls-client", b); err != nil {
			return "", err
		}
		err = readTLSProof(conn, peer, "tls-server", b)
	}
	if err != nil {
		return "", err
	}
	return peer, nil
}

// Proofs are fixed-width binary signatures, independently length-prefixed so
// that a malformed or premature RPC cannot trigger a large allocation.
func readTLSProof(r io.Reader, peer, role string, b tlsBinding) error {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return ErrOffline
	}
	if binary.BigEndian.Uint32(h[:]) != SignatureSize {
		return ErrAuth
	}
	var proof [SignatureSize]byte
	if _, err := io.ReadFull(r, proof[:]); err != nil {
		return ErrOffline
	}
	if !verify(peer, role, b, proof[:]) {
		return ErrAuth
	}
	return nil
}

func (i *Identity) writeTLSProof(w io.Writer, role string, b tlsBinding) error {
	proof, err := i.sign(role, b)
	if err != nil || len(proof) != SignatureSize {
		return ErrAuth
	}
	var frame [4 + SignatureSize]byte
	binary.BigEndian.PutUint32(frame[:], SignatureSize)
	copy(frame[4:], proof)
	if n, err := w.Write(frame[:]); err != nil || n != len(frame) {
		return ErrOffline
	}
	return nil
}
