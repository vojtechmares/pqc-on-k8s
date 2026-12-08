package check

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// Leaf is what the scanner learns from the first certificate of a chain.
type Leaf struct {
	Key                Key
	Subject            string
	SignatureAlgorithm string
	// WeakSignature is true for MD2, MD5 and SHA-1 based signatures.
	WeakSignature bool
}

// ParseLeaf parses the first CERTIFICATE block of a PEM bundle. By the
// convention used by cert-manager and kubernetes.io/tls Secrets, that is
// the leaf certificate. Only public data is read.
func ParseLeaf(bundle []byte) (Leaf, error) {
	rest := bundle
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return Leaf{}, errors.New("no CERTIFICATE block found in tls.crt")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return Leaf{}, fmt.Errorf("parse certificate: %w", err)
		}
		return leafFromCert(cert)
	}
}

func leafFromCert(cert *x509.Certificate) (Leaf, error) {
	l := Leaf{
		Subject:            cert.Subject.String(),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
	}
	if l.Subject == "" && len(cert.DNSNames) > 0 {
		l.Subject = cert.DNSNames[0]
	}
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		l.Key = Key{Algorithm: AlgRSA, Size: pub.N.BitLen()}
	case *ecdsa.PublicKey:
		l.Key = Key{Algorithm: AlgECDSA, Size: pub.Curve.Params().BitSize}
	case ed25519.PublicKey:
		l.Key = Key{Algorithm: AlgEd25519}
	default:
		l.Key = Key{Algorithm: cert.PublicKeyAlgorithm.String()}
	}
	switch cert.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		l.WeakSignature = true
	}
	return l, nil
}
