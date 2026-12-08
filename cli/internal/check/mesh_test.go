package check_test

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"pqc-on-k8s.dev/cli/internal/check"
)

// The template of a controller owned Pod is checked on its owner, so the Pod
// itself is out of scope and not counted.
func TestControllerOwnedPodIsNotScanned(t *testing.T) {
	pod := `
apiVersion: v1
kind: Pod
metadata:
  name: web-7d9c-abcde
  namespace: prod
  annotations: {config.linkerd.io/skip-inbound-ports: "4222"}
  ownerReferences: [{apiVersion: apps/v1, kind: ReplicaSet, name: web-7d9c, uid: "1", controller: true}]
spec:
  containers: [{name: web, image: web}]
`
	res := check.New(check.Options{}).Run(load(t, pod).Objects)
	if res.Scanned != 0 || len(res.Findings) != 0 {
		t.Fatalf("want the owned Pod skipped, got scanned=%d findings=%+v", res.Scanned, res.Findings)
	}
}

func TestBypassAnnotationNamesTheMesh(t *testing.T) {
	job := `
apiVersion: batch/v1
kind: Job
metadata: {name: migrate, namespace: prod}
spec:
  template:
    metadata:
      annotations:
        traffic.kuma.io/exclude-outbound-ips: "10.0.0.5"
        config.linkerd.io/skip-outbound-ports: "  "
    spec:
      containers: [{name: migrate, image: migrate}]
`
	res := check.New(check.Options{}).Run(load(t, job).Objects)
	got := findRule(res.Findings, check.RuleMeshBypass)
	if len(got) != 1 || !strings.Contains(got[0].Message, "Kuma proxy") {
		t.Fatalf("want one PQC008 for Kuma and none for the blank Linkerd value, got %+v", res.Findings)
	}
}

// A Namespace only carries Linkerd's annotations to its pods.
func TestNamespaceOnlyLinkerdAnnotationsCount(t *testing.T) {
	ns := `
apiVersion: v1
kind: Namespace
metadata:
  name: prod
  annotations: {traffic.sidecar.istio.io/excludeOutboundPorts: "5432"}
`
	res := check.New(check.Options{}).Run(load(t, ns).Objects)
	if len(res.Findings) != 0 {
		t.Fatalf("Istio does not read its pod annotations from a Namespace, got %+v", res.Findings)
	}
}

func TestPodCertificateKeyTypes(t *testing.T) {
	for _, tc := range []struct {
		keyType          string
		baseline, strict bool // want a finding
	}{
		{"RSA3072", false, true},
		{"RSA4096", false, true},
		{"ECDSAP256", false, true},
		{"ECDSAP384", false, false},
		{"ECDSAP521", false, true},
		{"ED25519", false, true},
	} {
		pod := `
apiVersion: v1
kind: Pod
metadata: {name: web, namespace: prod}
spec:
  containers: [{name: web, image: web}]
  volumes:
    - name: creds
      projected:
        sources:
          - serviceAccountToken: {path: token}
          - podCertificate: {signerName: example.com/a, keyType: ` + tc.keyType + `, credentialBundlePath: b.pem}
`
		for _, p := range []struct {
			profile check.Profile
			want    bool
		}{{check.ProfileBaseline, tc.baseline}, {check.ProfileStrict, tc.strict}} {
			got := findRule(check.New(check.Options{Profile: p.profile}).Run(load(t, pod).Objects).Findings, check.RuleWorkloadKey)
			if (len(got) == 1) != p.want {
				t.Errorf("%s %s: want finding=%v, got %+v", tc.keyType, p.profile, p.want, got)
			}
			if len(got) == 1 && !strings.Contains(got[0].Message, "spec.volumes[0].projected.sources[1].podCertificate.keyType") {
				t.Errorf("message must name the field path: %s", got[0].Message)
			}
		}
	}
}

func TestIstioMeshConfigWorkloadKey(t *testing.T) {
	cm := func(name, mesh string) string {
		return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: " + name + ", namespace: istio-system}\ndata:\n  mesh: |-\n" + indent(mesh, "    ") + "\n"
	}
	for _, tc := range []struct {
		name, mesh string
		baseline   bool // want a PQC011
	}{
		{"istio", "trustDomain: cluster.local", true},
		{"istio", "defaultConfig:\n  proxyMetadata:\n    WORKLOAD_RSA_KEY_SIZE: 4096", false}, // unquoted number
		{"istio", "defaultConfig:\n  proxyMetadata:\n    WORKLOAD_RSA_KEY_SIZE: \"2048\"", true},
		{"istio-1-32", "defaultConfig:\n  proxyMetadata:\n    ECC_SIGNATURE_ALGORITHM: ECDSA", false},
	} {
		res := check.New(check.Options{}).Run(load(t, cm(tc.name, tc.mesh)).Objects)
		if res.Scanned != 1 {
			t.Fatalf("%s must be recognised as the mesh configuration", tc.name)
		}
		if got := findRule(res.Findings, check.RuleWorkloadKey); (len(got) == 1) != tc.baseline {
			t.Errorf("%q: want finding=%v, got %+v", tc.mesh, tc.baseline, res.Findings)
		}
	}
	// Other ConfigMaps are out of scope, even when they hold a mesh key.
	res := check.New(check.Options{}).Run(load(t, cm("app-settings", "trustDomain: x")).Objects)
	if res.Scanned != 0 {
		t.Fatalf("an unrelated ConfigMap must not be scanned, got %+v", res)
	}
}

func TestIstioTLSDefaultsWithoutHybridGroup(t *testing.T) {
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: istio, namespace: istio-system}\ndata:\n  mesh: |-\n" +
		"    defaultConfig: {proxyMetadata: {ECC_SIGNATURE_ALGORITHM: ECDSA, ECC_CURVE: P384}}\n    tlsDefaults: {ecdhCurves: [P-256, X25519]}\n"
	res := check.New(check.Options{Profile: check.ProfileStrict}).Run(load(t, cm).Objects)
	if got := findRule(res.Findings, check.RuleHybridRuledOut); len(got) != 1 || len(res.Findings) != 1 {
		t.Fatalf("want exactly one PQC009, got %+v", res.Findings)
	}
}

func TestConsulMeshDirections(t *testing.T) {
	for _, tc := range []struct {
		tls  string
		want bool // want a PQC009
	}{
		{"{incoming: {tlsMinVersion: TLSv1_3}, outgoing: {tlsMinVersion: TLSv1_3}}", false},
		// The hybrid group is listed, but outgoing connections stay at TLS 1.2 by default.
		{"{incoming: {ecdhCurves: [X25519MLKEM768]}, outgoing: {ecdhCurves: [X25519MLKEM768]}}", true},
		{"{incoming: {ecdhCurves: [X25519MLKEM768]}, outgoing: {ecdhCurves: [X25519MLKEM768], tlsMaxVersion: TLSv1_3}}", false},
		{"{incoming: {tlsMinVersion: TLSv1_3}, outgoing: {tlsMinVersion: TLSv1_3, tlsMaxVersion: TLSv1_2}}", true},
	} {
		mesh := "apiVersion: consul.hashicorp.com/v1alpha1\nkind: Mesh\nmetadata: {name: mesh, namespace: consul}\nspec:\n  tls: " + tc.tls + "\n"
		got := findRule(check.New(check.Options{}).Run(load(t, mesh).Objects).Findings, check.RuleHybridRuledOut)
		if (len(got) == 1) != tc.want {
			t.Errorf("%s: want finding=%v, got %+v", tc.tls, tc.want, got)
		}
	}
}

func TestDestinationRuleFollowsClientCertificates(t *testing.T) {
	dr := `
apiVersion: networking.istio.io/v1
kind: DestinationRule
metadata: {name: db, namespace: prod}
spec:
  host: db.example.com
  trafficPolicy:
    portLevelSettings:
      - port: {number: 5432}
        tls: {mode: MUTUAL, credentialName: web-tls}
`
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+dr).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "DestinationRule" || !strings.Contains(got[0].Message, "portLevelSettings[0].tls.credentialName") {
		t.Fatalf("want one PQC004 on the DestinationRule, got %+v", res.Findings)
	}
}

func TestSkupperTLSCredentials(t *testing.T) {
	listener := `
apiVersion: skupper.io/v2alpha1
kind: Listener
metadata: {name: db, namespace: prod}
spec: {host: db, port: 5432, routingKey: db, tlsCredentials: web-tls}
`
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+listener).Objects)
	if got := findRule(res.Findings, check.RuleReferenceWeakKey); len(got) != 1 || got[0].Kind != "Listener" {
		t.Fatalf("want one PQC004 on the Skupper Listener, got %+v", res.Findings)
	}
}

// Well-known Secrets are read only with secret inspection, and a missing one
// is not reported.
func TestCiliumWellKnownSecrets(t *testing.T) {
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	config := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cilium-config, namespace: kube-system}\ndata: {enable-ipsec: \"true\"}\n"
	hubble := strings.NewReplacer("name: web-tls", "name: hubble-server-certs", "namespace: prod", "namespace: kube-system").
		Replace(secretManifest(selfSigned(t, rsa2048)))

	f := load(t, config+"---\n"+hubble)
	if res := check.New(check.Options{}).Run(f.Objects); len(res.Findings) != 0 {
		t.Fatalf("without secret inspection nothing is read, got %+v", res.Findings)
	}
	res := check.New(check.Options{Secrets: f}).Run(f.Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || !strings.Contains(got[0].Message, "Cilium's Hubble server uses Secret kube-system/hubble-server-certs") {
		t.Fatalf("want one PQC004 for the Hubble server Secret, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Remediation, "hubble.tls.auto.method") {
		t.Errorf("want the Cilium specific fix, got %q", got[0].Remediation)
	}
	if len(findRule(res.Findings, check.RuleUnresolvedRef)) != 0 {
		t.Errorf("missing well-known Secrets must not be reported: %+v", res.Findings)
	}
}

// Istio's CA Secrets keep the certificate under ca-cert.pem.
func TestIstioCASecretKey(t *testing.T) {
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	config := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: istio, namespace: istio-system}\ndata:\n  mesh: \"defaultConfig: {proxyMetadata: {ECC_SIGNATURE_ALGORITHM: ECDSA}}\"\n"
	ca := strings.NewReplacer("name: web-tls", "name: istio-ca-secret", "namespace: prod", "namespace: istio-system",
		"type: kubernetes.io/tls", "type: istio.io/ca-root", "tls.crt:", "ca-cert.pem:").Replace(secretManifest(selfSigned(t, rsa2048)))
	f := load(t, config+"---\n"+ca)
	res := check.New(check.Options{Secrets: f}).Run(f.Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || !strings.Contains(got[0].Message, "istiod's self-signed CA uses Secret istio-system/istio-ca-secret") {
		t.Fatalf("want one PQC004 for istiod's CA, got %+v", res.Findings)
	}
}

func TestSourcesRefuseNonCertificateKeys(t *testing.T) {
	f := load(t, secretManifest("CERT"))
	if _, err := f.GetCertificate("prod", "web-tls", []string{"tls.key"}); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("reading tls.key must be refused, got %v", err)
	}
}
