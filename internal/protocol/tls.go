package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"time"
)

// The authenticated identity is the raw Ed25519 public key. DNS and public
// roots play no role. TLS CertificateVerify proves possession on each call.
func (i *Identity) Certificate() (tls.Certificate, error) {
	now := time.Now()
	template := &x509.Certificate{
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, i.signing.Public(), i.signing)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: i.signing, Leaf: leaf}, nil
}
func PeerID(cs tls.ConnectionState) (string, error) {
	if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != ALPN || len(cs.PeerCertificates) != 1 {
		return "", ErrAuth
	}
	c := cs.PeerCertificates[0]
	k, ok := c.PublicKey.(ed25519.PublicKey)
	if !ok || len(k) != ed25519.PublicKeySize || c.SignatureAlgorithm != x509.PureEd25519 ||
		time.Now().Before(c.NotBefore) || time.Now().After(c.NotAfter) ||
		c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		return "", ErrAuth
	}
	return hex.EncodeToString(k), nil
}
