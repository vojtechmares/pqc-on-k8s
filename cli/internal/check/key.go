// Package check implements the pqc-check rules: it inspects Kubernetes
// resources for weak TLS key material and for cert-manager configuration
// that would produce it.
//
// The rules mirror the Kyverno policies in the repository's policy/
// directory, so a cluster without Kyverno gets the same answers.
package check

import (
	"fmt"
	"strings"
)

// Profile selects how strict the key rules are.
type Profile string

const (
	// ProfileBaseline flags RSA keys of 2048 bits or less.
	ProfileBaseline Profile = "baseline"
	// ProfileStrict allows only ECDSA with the P-384 curve.
	ProfileStrict Profile = "strict"
)

// MaxWeakRSABits is the largest RSA key size that is reported as weak.
const MaxWeakRSABits = 2048

// Algorithm names, spelled the way cert-manager spells them.
const (
	AlgRSA     = "RSA"
	AlgECDSA   = "ECDSA"
	AlgEd25519 = "Ed25519"
)

// Key describes a public key in terms the rules understand.
type Key struct {
	Algorithm string // RSA, ECDSA, Ed25519 or another/unknown value
	Size      int    // bits for RSA, curve size for ECDSA, 0 for Ed25519
	// Defaulted lists which fields were not set explicitly and were
	// filled in from cert-manager defaults. Used for messages only.
	Defaulted []string
}

func (k Key) String() string {
	switch k.Algorithm {
	case AlgEd25519:
		return "Ed25519"
	case AlgECDSA:
		return fmt.Sprintf("ECDSA P-%d", k.Size)
	case AlgRSA:
		return fmt.Sprintf("RSA %d bit", k.Size)
	default:
		return fmt.Sprintf("%s %d", k.Algorithm, k.Size)
	}
}

// Note returns a short suffix explaining defaulted fields.
func (k Key) Note() string {
	if len(k.Defaulted) == 0 {
		return ""
	}
	return " (cert-manager default for unset " + strings.Join(k.Defaulted, " and ") + ")"
}

// ResolveKeySpec applies cert-manager defaults to a possibly incomplete
// privateKey spec: an empty algorithm means RSA, an unset RSA size means
// 2048 and an unset ECDSA size means 256. Ed25519 ignores size.
//
// A nil size means "not set".
func ResolveKeySpec(algorithm string, size *int) Key {
	k := Key{Algorithm: algorithm}
	if k.Algorithm == "" {
		k.Algorithm = AlgRSA
		k.Defaulted = append(k.Defaulted, "algorithm")
	}
	switch k.Algorithm {
	case AlgEd25519:
		return k
	case AlgECDSA:
		if size == nil {
			k.Size = 256
			k.Defaulted = append(k.Defaulted, "size")
		} else {
			k.Size = *size
		}
	default: // RSA and anything unknown behave like RSA for sizing
		if size == nil {
			k.Size = 2048
			k.Defaulted = append(k.Defaulted, "size")
		} else {
			k.Size = *size
		}
	}
	return k
}

// Verdict is the result of evaluating a key against a profile.
type Verdict struct {
	OK     bool
	Reason string
}

// EvaluateKey applies a profile to a key.
//
// Baseline: RSA keys of 2048 bits or less are weak, everything else passes.
// Strict: only ECDSA P-384 passes. Ed25519 and RSA of any size do not.
func EvaluateKey(k Key, p Profile) Verdict {
	switch p {
	case ProfileStrict:
		if k.Algorithm == AlgECDSA && k.Size == 384 {
			return Verdict{OK: true}
		}
		return Verdict{Reason: fmt.Sprintf("%s key%s is not ECDSA P-384, the only key type allowed by the strict profile", k, k.Note())}
	default:
		if k.Algorithm == AlgRSA && k.Size <= MaxWeakRSABits {
			return Verdict{Reason: fmt.Sprintf("%s key%s is at or below the %d bit limit", k, k.Note(), MaxWeakRSABits)}
		}
		return Verdict{OK: true}
	}
}

// Remediation is the suggested fix shown with key findings.
func Remediation(p Profile) string {
	if p == ProfileStrict {
		return "use privateKey algorithm ECDSA with size 384"
	}
	return "use ECDSA with size 384, or RSA with size 4096 (cert-manager accepts RSA sizes 2048, 4096 and 8192)"
}
