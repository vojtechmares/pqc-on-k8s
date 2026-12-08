package check_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"pqc-on-k8s.dev/cli/internal/check"
)

func rsaKey(t *testing.T, bits int) crypto.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ecKey(t *testing.T, c elliptic.Curve) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func publicKeyPEM(t *testing.T, k crypto.Signer) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func run(t *testing.T, p check.Profile, manifest string) check.Result {
	t.Helper()
	return check.New(check.Options{Profile: p}).Run(load(t, manifest).Objects)
}

// --- Webhook and aggregated API CAs --------------------------------------------

func TestWebhookCABundle(t *testing.T) {
	weak := base64.StdEncoding.EncodeToString([]byte(selfSigned(t, rsaKey(t, 2048))))
	strong := base64.StdEncoding.EncodeToString([]byte(selfSigned(t, ecKey(t, elliptic.P384()))))
	manifest := `
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: policy-engine}
webhooks:
  - name: a.example.com
    clientConfig: {caBundle: ` + weak + `}
  - name: b.example.com
    clientConfig: {caBundle: ` + weak + `}
  - name: c.example.com
    clientConfig: {caBundle: ` + strong + `}
  - name: d.example.com
    clientConfig: {url: "https://example.com"}
`
	res := run(t, check.ProfileBaseline, manifest)
	got := findRule(res.Findings, check.RuleClusterKey)
	// The same CA in two webhooks is reported once.
	if len(got) != 1 || got[0].Severity != check.SeverityError || !strings.Contains(got[0].Message, "webhooks[0].clientConfig.caBundle") {
		t.Fatalf("want one PQC012 error for the RSA 2048 CA, got %+v", res.Findings)
	}
}

func TestAPIServiceAndCRDCABundle(t *testing.T) {
	p256 := base64.StdEncoding.EncodeToString([]byte(selfSigned(t, ecKey(t, elliptic.P256()))))
	manifests := `
apiVersion: apiregistration.k8s.io/v1
kind: APIService
metadata: {name: v1beta1.metrics.k8s.io}
spec:
  group: metrics.k8s.io
  version: v1beta1
  caBundle: ` + p256 + `
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.example.com}
spec:
  conversion:
    strategy: Webhook
    webhook:
      clientConfig: {caBundle: ` + p256 + `}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: gadgets.example.com}
spec:
  conversion: {strategy: None}
`
	if res := run(t, check.ProfileBaseline, manifests); len(res.Findings) != 0 || res.Scanned != 2 {
		t.Fatalf("baseline: want P-256 CAs to pass and the CRD without a webhook out of scope, got scanned=%d %+v", res.Scanned, res.Findings)
	}
	res := run(t, check.ProfileStrict, manifests)
	if got := findRule(res.Findings, check.RuleClusterKey); len(got) != 2 {
		t.Fatalf("strict: want PQC012 for the APIService and the CRD, got %+v", res.Findings)
	}
}
