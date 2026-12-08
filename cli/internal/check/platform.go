package check

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// platformRegistry covers the cluster itself: the CAs that the API server
// trusts for webhooks and aggregated APIs.
func platformRegistry() []KindSpec {
	const k8s = "Kubernetes"
	return []KindSpec{
		{Group: "admissionregistration.k8s.io", Kind: "ValidatingWebhookConfiguration", Controller: k8s, Checks: webhookChecks},
		{Group: "admissionregistration.k8s.io", Kind: "MutatingWebhookConfiguration", Controller: k8s, Checks: webhookChecks},
		{Group: "apiregistration.k8s.io", Kind: "APIService", Controller: k8s, Checks: apiServiceChecks},
		{Group: "apiextensions.k8s.io", Kind: "CustomResourceDefinition", Controller: k8s, Select: hasConversionWebhook, Checks: crdChecks},
	}
}

// --- Public keys -------------------------------------------------------------

// keyOf describes a parsed public key.
func keyOf(pub crypto.PublicKey) (Key, bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return Key{Algorithm: AlgRSA, Size: k.N.BitLen()}, true
	case *ecdsa.PublicKey:
		return Key{Algorithm: AlgECDSA, Size: k.Curve.Params().BitSize}, true
	case ed25519.PublicKey:
		return Key{Algorithm: AlgEd25519}, true
	}
	return Key{}, false
}

// pemKey is one public key found in PEM data, with what it came from.
type pemKey struct {
	Key  Key
	From string // the certificate subject, or "public key"
	id   string // identifies the key, to report it once
}

// keysFromPEM reads every public key and certificate in PEM data. Private
// keys and unknown blocks are skipped without being parsed.
func keysFromPEM(data []byte) []pemKey {
	var out []pemKey
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return out
		}
		var (
			pub  crypto.PublicKey
			from = "public key"
			err  error
		)
		switch block.Type {
		case "CERTIFICATE":
			var c *x509.Certificate
			if c, err = x509.ParseCertificate(block.Bytes); err == nil {
				pub = c.PublicKey
				from = "certificate " + c.Subject.String()
			}
		case "PUBLIC KEY":
			pub, err = x509.ParsePKIXPublicKey(block.Bytes)
		case "RSA PUBLIC KEY":
			pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
		default:
			continue
		}
		if err != nil {
			continue
		}
		if k, ok := keyOf(pub); ok {
			sum := sha256.Sum256(block.Bytes)
			out = append(out, pemKey{Key: k, From: from, id: string(sum[:])})
		}
	}
}

// pemOrBase64 returns PEM data from a field that holds either PEM text or
// base64 encoded PEM, as caBundle fields do.
func pemOrBase64(v string) []byte {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "-----BEGIN") {
		return []byte(v)
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil
	}
	return b
}

// weakKeyIssues evaluates the keys in PEM data and reports each weak one once.
func weakKeyIssues(data []byte, where string, p Profile, rule, what, fix string, seen map[string]bool) []Issue {
	var out []Issue
	for _, k := range keysFromPEM(data) {
		if seen[k.id] {
			continue
		}
		seen[k.id] = true
		if v := EvaluateKey(k.Key, p); !v.OK {
			out = append(out, Issue{
				Rule:     rule,
				Severity: SeverityError,
				Message:  fmt.Sprintf("%s: %s, %s: %s", where, what, k.From, v.Reason),
				Fix:      fix,
			})
		}
	}
	return out
}

// --- Webhook and aggregated API CAs --------------------------------------------

const caBundleFix = "issue the serving certificate from a CA with an ECDSA P-384 key (or RSA 4096 for the baseline profile). " +
	"With cert-manager, create the CA as a Certificate with privateKey algorithm ECDSA and size 384 and let the cainjector fill caBundle. " +
	"Components that create their own webhook certificates have their own setting"

func caBundleIssues(bundle, where string, p Profile, seen map[string]bool) []Issue {
	if strings.TrimSpace(bundle) == "" {
		return nil
	}
	return weakKeyIssues(pemOrBase64(bundle), where, p, RuleClusterKey,
		"the API server trusts this CA for the TLS connection", caBundleFix, seen)
}

func webhookChecks(o *unstructured.Unstructured, p Profile) []Issue {
	hooks, _, _ := unstructured.NestedSlice(o.Object, "webhooks")
	seen := map[string]bool{}
	var out []Issue
	for i, h := range hooks {
		cb, _, _ := unstructured.NestedString(asMap(h), "clientConfig", "caBundle")
		out = append(out, caBundleIssues(cb, fmt.Sprintf("webhooks[%d].clientConfig.caBundle", i), p, seen)...)
	}
	return out
}

func apiServiceChecks(o *unstructured.Unstructured, p Profile) []Issue {
	cb, _, _ := unstructured.NestedString(o.Object, "spec", "caBundle")
	return caBundleIssues(cb, "spec.caBundle", p, map[string]bool{})
}

func hasConversionWebhook(o *unstructured.Unstructured) bool {
	s, _, _ := unstructured.NestedString(o.Object, "spec", "conversion", "strategy")
	return s == "Webhook"
}

func crdChecks(o *unstructured.Unstructured, p Profile) []Issue {
	cb, _, _ := unstructured.NestedString(o.Object, "spec", "conversion", "webhook", "clientConfig", "caBundle")
	return caBundleIssues(cb, "spec.conversion.webhook.clientConfig.caBundle", p, map[string]bool{})
}
