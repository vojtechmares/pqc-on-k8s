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

// --- Service account issuer ----------------------------------------------------

func TestIssuerKeysFromAJWKSFile(t *testing.T) {
	rsa2048 := rsaKey(t, 2048).Public().(*rsa.PublicKey)
	n := base64.RawURLEncoding.EncodeToString(rsa2048.N.Bytes())
	jwks := `{"keys":[
  {"use":"sig","kty":"RSA","kid":"old","alg":"RS256","n":"` + n + `","e":"AQAB"},
  {"use":"sig","kty":"EC","kid":"new","alg":"ES384","crv":"P-384","x":"AA","y":"AA"}
]}`
	res := run(t, check.ProfileBaseline, jwks)
	got := findRule(res.Findings, check.RuleClusterKey)
	if res.Scanned != 1 || len(got) != 1 || !strings.Contains(got[0].Message, "kid old") {
		t.Fatalf("want one PQC012 for the RSA 2048 key only, got scanned=%d %+v", res.Scanned, res.Findings)
	}
	if got[0].Kind != check.KindIssuerKeys {
		t.Errorf("want the finding on %s, got %s", check.KindIssuerKeys, got[0].Kind)
	}
}

// --- kubeadm and kubelet configuration ---------------------------------------

func TestKubeadmEncryptionAlgorithm(t *testing.T) {
	cm := func(alg string) string {
		line := ""
		if alg != "" {
			line = "\n    encryptionAlgorithm: " + alg
		}
		return `
apiVersion: v1
kind: ConfigMap
metadata: {name: kubeadm-config, namespace: kube-system}
data:
  ClusterConfiguration: |
    apiVersion: kubeadm.k8s.io/v1beta4
    kind: ClusterConfiguration` + line + `
    kubernetesVersion: v1.37.0
`
	}
	for _, tc := range []struct {
		alg              string
		baseline, strict int
	}{
		{"", 1, 1}, {"RSA-2048", 1, 1}, {"RSA-4096", 0, 1}, {"ECDSA-P256", 0, 1}, {"ECDSA-P384", 0, 0},
	} {
		for p, want := range map[check.Profile]int{check.ProfileBaseline: tc.baseline, check.ProfileStrict: tc.strict} {
			res := run(t, p, cm(tc.alg))
			if got := findRule(res.Findings, check.RuleClusterKey); len(got) != want {
				t.Errorf("%q %s: want %d PQC012, got %+v", tc.alg, p, want, res.Findings)
			}
		}
	}
	// The same file given with -f.
	file := "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\nencryptionAlgorithm: RSA-3072\n"
	if got := findRule(run(t, check.ProfileBaseline, file).Findings, check.RuleClusterKey); len(got) != 0 {
		t.Errorf("RSA-3072 is accepted by the baseline profile, got %+v", got)
	}
}

func TestKubeadmConfigMapOutsideKubeSystemIsIgnored(t *testing.T) {
	cm := `
apiVersion: v1
kind: ConfigMap
metadata: {name: kubeadm-config, namespace: default}
data: {ClusterConfiguration: "kind: ClusterConfiguration\n"}
`
	if res := run(t, check.ProfileBaseline, cm); res.Scanned != 0 {
		t.Fatalf("want the ConfigMap out of scope, got scanned=%d %+v", res.Scanned, res.Findings)
	}
}

func TestKubeletCurvePreferences(t *testing.T) {
	cm := func(list string) string {
		return `
apiVersion: v1
kind: ConfigMap
metadata: {name: kubelet-config, namespace: kube-system}
data:
  kubelet: |
    apiVersion: kubelet.config.k8s.io/v1beta1
    kind: KubeletConfiguration
` + list
	}
	for list, want := range map[string]int{
		"":                                    0,
		"    tlsCurvePreferences: [23, 29]\n": 1,
		"    tlsCurvePreferences:\n    - 4588\n    - 29\n": 0,
	} {
		if got := findRule(run(t, check.ProfileBaseline, cm(list)).Findings, check.RuleHybridRuledOut); len(got) != want {
			t.Errorf("%q: want %d PQC009, got %+v", list, want, got)
		}
	}
	file := "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\ntlsCurvePreferences: [29]\n"
	if got := findRule(run(t, check.ProfileBaseline, file).Findings, check.RuleHybridRuledOut); len(got) != 1 {
		t.Errorf("KubeletConfiguration file: want one PQC009, got %+v", got)
	}
}

// --- Control plane Pods --------------------------------------------------------

func apiServerPod(flags ...string) string {
	cmd := "[kube-apiserver, --advertise-address=10.0.0.10"
	for _, f := range flags {
		cmd += ", " + f
	}
	return `
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver-cp-1
  namespace: kube-system
  labels: {component: kube-apiserver, tier: control-plane}
  ownerReferences: [{apiVersion: v1, kind: Node, name: cp-1, uid: "1", controller: true}]
spec:
  containers:
    - name: kube-apiserver
      image: registry.k8s.io/kube-apiserver:v1.37.0
      command: ` + cmd + `]
`
}

func TestAPIServerEncryptionAtRest(t *testing.T) {
	res := run(t, check.ProfileBaseline, apiServerPod())
	if got := findRule(res.Findings, check.RuleAtRest); res.Scanned != 1 || len(got) != 1 {
		t.Fatalf("want the mirror Pod scanned and one PQC013, got scanned=%d %+v", res.Scanned, res.Findings)
	}
	for _, flags := range [][]string{
		{"--encryption-provider-config=/etc/kubernetes/enc/config.yaml"},
		{"--encryption-provider-config", "/etc/kubernetes/enc/config.yaml"},
	} {
		if res := run(t, check.ProfileBaseline, apiServerPod(flags...)); len(res.Findings) != 0 {
			t.Errorf("%v: want no findings, got %+v", flags, res.Findings)
		}
	}
}

func TestControlPlaneCurvePreferences(t *testing.T) {
	enc := "--encryption-provider-config=/etc/kubernetes/enc/config.yaml"
	if got := findRule(run(t, check.ProfileBaseline, apiServerPod(enc, "--tls-curve-preferences=23,29")).Findings, check.RuleHybridRuledOut); len(got) != 1 {
		t.Errorf("want one PQC009 for a classical curve list, got %+v", got)
	}
	if res := run(t, check.ProfileBaseline, apiServerPod(enc, "--tls-curve-preferences=4588,29")); len(res.Findings) != 0 {
		t.Errorf("want no findings with X25519MLKEM768 in the list, got %+v", res.Findings)
	}
}

// --- Encryption at rest --------------------------------------------------------

func TestEncryptionConfiguration(t *testing.T) {
	key16 := base64.StdEncoding.EncodeToString(make([]byte, 16))
	key32 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg := func(resources, providers string) string {
		return "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n  - resources: " + resources + "\n    providers:\n" + providers
	}
	aescbc := func(k string) string {
		return "      - aescbc: {keys: [{name: key1, secret: " + k + "}]}\n      - identity: {}\n"
	}
	for _, tc := range []struct {
		name, manifest   string
		baseline, strict int
	}{
		{"identity first", cfg("[secrets]", "      - identity: {}\n"+aescbc(key32)), 1, 1},
		{"AES-128", cfg("[secrets]", aescbc(key16)), 0, 1},
		{"AES-256", cfg("[secrets]", aescbc(key32)), 0, 0},
		{"kms", cfg("['*.']", "      - kms: {apiVersion: v2, name: vault, endpoint: unix:///var/run/kms.sock}\n"), 0, 0},
		{"no entry for secrets", cfg("[configmaps]", aescbc(key32)), 1, 1},
	} {
		for p, want := range map[check.Profile]int{check.ProfileBaseline: tc.baseline, check.ProfileStrict: tc.strict} {
			if got := findRule(run(t, p, tc.manifest).Findings, check.RuleAtRest); len(got) != want {
				t.Errorf("%s %s: want %d PQC013, got %+v", tc.name, p, want, got)
			}
		}
	}
}

// --- Image signature verification ---------------------------------------------

func TestImageSigningKeys(t *testing.T) {
	rsa2048 := publicKeyPEM(t, rsaKey(t, 2048))
	p256 := publicKeyPEM(t, ecKey(t, elliptic.P256()))
	ivp := `
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata: {name: verify-images}
spec:
  attestors:
    - name: legacy
      cosign:
        key:
          data: |
` + indent(rsa2048, "            ") + `
    - name: current
      cosign:
        key:
          data: |
` + indent(p256, "            ") + `
`
	res := run(t, check.ProfileBaseline, ivp)
	got := findRule(res.Findings, check.RuleSigningKey)
	if len(got) != 1 || !strings.Contains(got[0].Message, "spec.attestors[0].cosign.key.data") {
		t.Fatalf("baseline: want one PQC014 for the RSA 2048 key, got %+v", res.Findings)
	}
	if got := findRule(run(t, check.ProfileStrict, ivp).Findings, check.RuleSigningKey); len(got) != 2 {
		t.Fatalf("strict: want PQC014 for both keys, got %+v", got)
	}

	cpol := `
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {name: verify-images}
spec:
  rules:
    - name: verify
      verifyImages:
        - imageReferences: ["registry.example.com/*"]
          attestors:
            - entries:
                - keys:
                    publicKeys: |
` + indent(rsa2048, "                      ") + `
`
	if got := findRule(run(t, check.ProfileBaseline, cpol).Findings, check.RuleSigningKey); len(got) != 1 {
		t.Fatalf("ClusterPolicy: want one PQC014, got %+v", got)
	}

	cip := `
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata: {name: signed}
spec:
  images: [{glob: "registry.example.com/**"}]
  authorities:
    - key:
        data: |
` + indent(rsa2048, "          ") + `
`
	if got := findRule(run(t, check.ProfileBaseline, cip).Findings, check.RuleSigningKey); len(got) != 1 {
		t.Fatalf("ClusterImagePolicy: want one PQC014, got %+v", got)
	}
}
