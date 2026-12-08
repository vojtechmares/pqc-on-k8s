package check

import (
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
)

func intp(n int) *int { return &n }

func TestResolveKeySpec(t *testing.T) {
	tests := []struct {
		name string
		alg  string
		size *int
		want Key
	}{
		{"all unset is RSA 2048", "", nil, Key{Algorithm: AlgRSA, Size: 2048}},
		{"RSA without size is 2048", AlgRSA, nil, Key{Algorithm: AlgRSA, Size: 2048}},
		{"RSA 4096", AlgRSA, intp(4096), Key{Algorithm: AlgRSA, Size: 4096}},
		{"ECDSA without size is 256", AlgECDSA, nil, Key{Algorithm: AlgECDSA, Size: 256}},
		{"ECDSA 384", AlgECDSA, intp(384), Key{Algorithm: AlgECDSA, Size: 384}},
		{"Ed25519 ignores size", AlgEd25519, intp(4096), Key{Algorithm: AlgEd25519}},
		{"size without algorithm is RSA", "", intp(4096), Key{Algorithm: AlgRSA, Size: 4096}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveKeySpec(tc.alg, tc.size)
			if got.Algorithm != tc.want.Algorithm || got.Size != tc.want.Size {
				t.Fatalf("got %s %d, want %s %d", got.Algorithm, got.Size, tc.want.Algorithm, tc.want.Size)
			}
		})
	}
}

func TestEvaluateKey(t *testing.T) {
	tests := []struct {
		name     string
		key      Key
		baseline bool
		strict   bool
	}{
		{"RSA 1024", Key{Algorithm: AlgRSA, Size: 1024}, false, false},
		{"RSA 2048", Key{Algorithm: AlgRSA, Size: 2048}, false, false},
		{"RSA 3072", Key{Algorithm: AlgRSA, Size: 3072}, true, false},
		{"RSA 4096", Key{Algorithm: AlgRSA, Size: 4096}, true, false},
		{"ECDSA P-256", Key{Algorithm: AlgECDSA, Size: 256}, true, false},
		{"ECDSA P-384", Key{Algorithm: AlgECDSA, Size: 384}, true, true},
		{"ECDSA P-521", Key{Algorithm: AlgECDSA, Size: 521}, true, false},
		{"Ed25519", Key{Algorithm: AlgEd25519}, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := EvaluateKey(tc.key, ProfileBaseline).OK; got != tc.baseline {
				t.Errorf("baseline: got OK=%v, want %v", got, tc.baseline)
			}
			if got := EvaluateKey(tc.key, ProfileStrict).OK; got != tc.strict {
				t.Errorf("strict: got OK=%v, want %v", got, tc.strict)
			}
		})
	}
}

func TestEvaluateKeyMentionsDefault(t *testing.T) {
	v := EvaluateKey(ResolveKeySpec("", nil), ProfileBaseline)
	if v.OK || !strings.Contains(v.Reason, "default") {
		t.Fatalf("expected a failing verdict that mentions the default, got %+v", v)
	}
}

func TestWeakSignatureAlgorithms(t *testing.T) {
	for alg, weak := range map[x509.SignatureAlgorithm]bool{
		x509.SHA1WithRSA:      true,
		x509.MD5WithRSA:       true,
		x509.ECDSAWithSHA1:    true,
		x509.SHA256WithRSA:    false,
		x509.ECDSAWithSHA384:  false,
		x509.SHA384WithRSAPSS: false,
	} {
		l, err := leafFromCert(&x509.Certificate{SignatureAlgorithm: alg, PublicKey: &rsa.PublicKey{N: big.NewInt(1)}})
		if err != nil {
			t.Fatal(err)
		}
		if l.WeakSignature != weak {
			t.Errorf("%s: WeakSignature=%v, want %v", alg, l.WeakSignature, weak)
		}
	}
}
