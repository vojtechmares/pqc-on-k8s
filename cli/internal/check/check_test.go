package check_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"pqc-on-k8s.dev/cli/internal/check"
	"pqc-on-k8s.dev/cli/internal/source"
)

const testsDir = "../../../policy/tests"

type caseFile struct {
	Cases []struct {
		File     string `json:"file"`
		Kind     string `json:"kind"`
		Baseline string `json:"baseline"`
		Strict   string `json:"strict"`
	} `json:"cases"`
}

// TestFixtures runs every fixture shared with the Kyverno policy tests and
// checks the outcome per profile. A fixture "fails" if it produces a finding
// at warning level or above.
func TestFixtures(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(testsDir, "cases.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cf caseFile
	if err := yaml.Unmarshal(raw, &cf); err != nil {
		t.Fatal(err)
	}
	if len(cf.Cases) == 0 {
		t.Fatal("cases.yaml has no cases")
	}
	for _, c := range cf.Cases {
		for _, prof := range []check.Profile{check.ProfileBaseline, check.ProfileStrict} {
			want := c.Baseline
			if prof == check.ProfileStrict {
				want = c.Strict
			}
			t.Run(strings.TrimSuffix(filepath.Base(c.File), ".yaml")+"/"+string(prof), func(t *testing.T) {
				f, err := source.LoadFiles([]string{filepath.Join(testsDir, c.File)}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(f.Objects) != 1 {
					t.Fatalf("fixture must hold exactly one resource, got %d", len(f.Objects))
				}
				res := check.New(check.Options{Profile: prof}).Run(f.Objects)
				if res.Scanned != 1 {
					t.Fatalf("resource kind %s was not recognised by the registry", c.Kind)
				}
				got := "pass"
				for _, fd := range res.Findings {
					if fd.Severity >= check.SeverityWarning {
						got = "fail"
					}
				}
				if got != want {
					t.Errorf("profile %s: got %s, want %s; findings: %+v", prof, got, want, res.Findings)
				}
			})
		}
	}
}

func load(t *testing.T, manifests string) *source.Files {
	t.Helper()
	f, err := source.LoadFiles([]string{"-"}, strings.NewReader(manifests))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func findRule(fs []check.Finding, rule string) []check.Finding {
	var out []check.Finding
	for _, f := range fs {
		if f.RuleID == rule {
			out = append(out, f)
		}
	}
	return out
}

const weakCert = `
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: web, namespace: prod}
spec:
  secretName: web-tls
  issuerRef: {name: ca}
  privateKey: {algorithm: RSA, size: 2048}
`

const strongCert = `
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: web, namespace: prod}
spec:
  secretName: web-tls
  issuerRef: {name: ca}
  privateKey: {algorithm: ECDSA, size: 384}
`

const traefikRoute = `
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata: {name: web, namespace: prod}
spec:
  tls: {secretName: web-tls}
`

// A controller CRD does not carry key settings, so a weak key is found by
// following the Secret reference to the Certificate that fills it.
func TestControllerCRDResolvesToCertificate(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+traefikRoute).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "IngressRoute" {
		t.Fatalf("want one PQC004 on the IngressRoute, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "prod/web") || !strings.Contains(got[0].Message, "RSA 2048") {
		t.Errorf("message should name the Certificate and the key: %s", got[0].Message)
	}
	if len(findRule(res.Findings, check.RuleCertificateKey)) != 1 {
		t.Errorf("the Certificate itself should also be reported once")
	}
}

const kongTCPIngress = `
apiVersion: configuration.konghq.com/v1beta1
kind: TCPIngress
metadata: {name: web, namespace: prod}
spec:
  tls:
    - hosts: [app.example.com]
      secretName: web-tls
  rules:
    - port: 443
      backend: {serviceName: web, servicePort: 8443}
`

// Kong's TCPIngress is the one Kong CRD with a TLS Secret reference.
func TestKongTCPIngressResolvesToCertificate(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+kongTCPIngress).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "TCPIngress" {
		t.Fatalf("want one PQC004 on the TCPIngress, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "spec.tls[0].secretName") {
		t.Errorf("message should name the field path: %s", got[0].Message)
	}
	if res := check.New(check.Options{}).Run(load(t, strongCert+"---"+kongTCPIngress).Objects); len(res.Findings) != 0 {
		t.Fatalf("a strong Certificate must give no findings, got %+v", res.Findings)
	}
}

const emissaryTLSContext = `
apiVersion: getambassador.io/v3alpha1
kind: TLSContext
metadata: {name: web, namespace: prod}
spec:
  hosts: [app.example.com]
  secret: web-tls
  ca_secret: client-ca
`

// Emissary's TLSContext names the server certificate in spec.secret. The CA in
// spec.ca_secret is not a server certificate and must not be followed.
func TestEmissaryTLSContextResolvesToCertificate(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+emissaryTLSContext).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "TLSContext" {
		t.Fatalf("want one PQC004 on the TLSContext, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "spec.secret") {
		t.Errorf("message should name the field path: %s", got[0].Message)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Message, "client-ca") {
			t.Errorf("ca_secret must not be followed: %+v", f)
		}
	}
}

const ciliumPolicy = `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: prod}
spec:
  endpointSelector: {matchLabels: {app: web}}
  ingress:
    - toPorts:
        - ports: [{port: "443", protocol: TCP}]
          terminatingTLS:
            secret: {namespace: prod, name: web-tls}
  egress:
    - toPorts:
        - ports: [{port: "443", protocol: TCP}]
          originatingTLS:
            secret: {namespace: prod, name: client-cert}
`

// terminatingTLS is server-side TLS and is followed. originatingTLS is the
// client certificate towards the upstream and is not.
func TestCiliumPolicyFollowsTerminatingTLSOnly(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+ciliumPolicy).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "CiliumNetworkPolicy" {
		t.Fatalf("want one PQC004 on the CiliumNetworkPolicy, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "spec.ingress[0].toPorts[0].terminatingTLS.secret") {
		t.Errorf("message should name the field path: %s", got[0].Message)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Message, "client-cert") {
			t.Errorf("originatingTLS must not be followed: %+v", f)
		}
	}
}

const ciliumSpecs = `
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata: {name: web}
specs:
  - endpointSelector: {}
    egress:
      - toPorts:
          - ports: [{port: "443", protocol: TCP}]
            terminatingTLS:
              secret: {namespace: prod, name: web-tls}
`

// A clusterwide policy has no namespace, and specs is a sibling of spec.
func TestCiliumClusterwidePolicySpecs(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+ciliumSpecs).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "CiliumClusterwideNetworkPolicy" {
		t.Fatalf("want one PQC004 on the CiliumClusterwideNetworkPolicy, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "specs[0].egress[0].toPorts[0].terminatingTLS.secret") {
		t.Errorf("message should name the field path: %s", got[0].Message)
	}
}

const pomeriumResource = `
apiVersion: ingress.pomerium.io/v1
kind: Pomerium
metadata: {name: global}
spec:
  secrets: pomerium/bootstrap
  certificates:
    - prod/web-tls
    - no-namespace
  caSecrets:
    - prod/client-ca
`

// spec.certificates holds "namespace/name" entries. An entry without a
// namespace is invalid for Pomerium and is skipped, and caSecrets is not followed.
func TestPomeriumCertificatesResolveToCertificate(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+pomeriumResource).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "Pomerium" {
		t.Fatalf("want one PQC004 on the Pomerium resource, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "spec.certificates[0]") {
		t.Errorf("message should name the field path: %s", got[0].Message)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Message, "client-ca") || strings.Contains(f.Message, "no-namespace") {
			t.Errorf("only valid namespace/name certificates are followed: %+v", f)
		}
	}
}

const citrixListener = `
apiVersion: citrix.com/v1
kind: Listener
metadata: {name: vip, namespace: prod}
spec:
  certificates:
    - secret: {name: web-tls}
    - preconfigured: adc-cert
    - secret: {name: other-tls, namespace: staging}
`

// A Citrix Listener names the Secret in spec.certificates[].secret, and the CRD
// says the namespace defaults to the namespace of the Listener. A certificate
// preconfigured on the ADC has no Secret.
func TestCitrixListenerResolvesToCertificate(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+citrixListener).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "Listener" {
		t.Fatalf("want one PQC004 on the Listener, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "spec.certificates[0].secret") {
		t.Errorf("message should name the field path: %s", got[0].Message)
	}
	if res := check.New(check.Options{}).Run(load(t, strongCert+"---"+citrixListener).Objects); len(findRule(res.Findings, check.RuleReferenceWeakKey)) != 0 {
		t.Fatalf("a strong Certificate must give no PQC004, got %+v", res.Findings)
	}
}

const f5TLSProfile = `
apiVersion: cis.f5.com/v1
kind: TLSProfile
metadata: {name: web, namespace: prod}
spec:
  tls:
    termination: reencrypt
    reference: hybrid
    clientSSLs: [web-tls, /Common/clientssl]
    serverSSLs: [backend-tls]
  hosts: [app.example.com]
`

const f5TLSProfileBigIP = `
apiVersion: cis.f5.com/v1
kind: TLSProfile
metadata: {name: web, namespace: prod}
spec:
  tls:
    termination: edge
    reference: bigip
    clientSSLs: [web-tls]
`

const f5TLSProfileSingle = `
apiVersion: cis.f5.com/v1
kind: TLSProfile
metadata: {name: web, namespace: prod}
spec:
  tls:
    termination: reencrypt
    reference: hybrid
    clientSSL: web-tls
    serverSSL: /Common/serverssl
  hosts: [app.example.com]
`

const f5TLSProfileSingleBigIP = `
apiVersion: cis.f5.com/v1
kind: TLSProfile
metadata: {name: web, namespace: prod}
spec:
  tls:
    termination: reencrypt
    reference: hybrid
    clientSSL: /Common/clientssl
    serverSSL: backend-tls
`

// F5's own examples name the Secret in the singular clientSSL when reference is
// secret or hybrid. A BIG-IP path there, and any serverSSL, is not followed.
func TestF5TLSProfileFollowsSingularClientSSL(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+f5TLSProfileSingle).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "TLSProfile" || !strings.Contains(got[0].Message, "spec.tls.clientSSL ") {
		t.Fatalf("want one PQC004 naming spec.tls.clientSSL, got %+v", res.Findings)
	}
	res = check.New(check.Options{}).Run(load(t, weakCert+"---"+f5TLSProfileSingleBigIP).Objects)
	if len(findRule(res.Findings, check.RuleReferenceWeakKey)) != 0 {
		t.Fatalf("a BIG-IP path and serverSSL must not be followed: %+v", res.Findings)
	}
}

// clientSSLs holds Secret names when spec.tls.reference is secret or hybrid.
// A value with a slash is a BIG-IP path, and serverSSLs are backend certificates.
func TestF5TLSProfileFollowsClientSecretsOnly(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+f5TLSProfile).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "TLSProfile" {
		t.Fatalf("want one PQC004 on the TLSProfile, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "spec.tls.clientSSLs[0]") {
		t.Errorf("message should name the field path: %s", got[0].Message)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Message, "backend-tls") || strings.Contains(f.Message, "/Common/") {
			t.Errorf("serverSSLs and BIG-IP paths must not be followed: %+v", f)
		}
	}
	res = check.New(check.Options{}).Run(load(t, weakCert+"---"+f5TLSProfileBigIP).Objects)
	if len(findRule(res.Findings, check.RuleReferenceWeakKey)) != 0 {
		t.Fatalf("reference bigip names BIG-IP profiles, not Secrets: %+v", res.Findings)
	}
}

const aviHostRule = `
apiVersion: ako.vmware.com/v1beta1
kind: HostRule
metadata: {name: web, namespace: prod}
spec:
  virtualhost:
    fqdn: app.example.com
    tls:
      sslKeyCertificate:
        name: web-tls
        type: secret
        alternateCertificate:
          name: avi-side-cert
          type: ref
`

const aviHostRuleRef = `
apiVersion: ako.vmware.com/v1beta1
kind: HostRule
metadata: {name: web, namespace: prod}
spec:
  virtualhost:
    tls:
      sslKeyCertificate:
        name: web-tls
        type: ref
`

// type "secret" names a Kubernetes Secret. type "ref" names an object in the
// Avi controller, even when a Secret with the same name exists.
func TestAviHostRuleFollowsSecretTypeOnly(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+aviHostRule).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "HostRule" {
		t.Fatalf("want one PQC004 on the HostRule, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "spec.virtualhost.tls.sslKeyCertificate") {
		t.Errorf("message should name the field path: %s", got[0].Message)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Message, "avi-side-cert") {
			t.Errorf("a ref type certificate is not a Secret: %+v", f)
		}
	}
	res = check.New(check.Options{}).Run(load(t, weakCert+"---"+aviHostRuleRef).Objects)
	if len(findRule(res.Findings, check.RuleReferenceWeakKey)) != 0 {
		t.Fatalf("type ref must not be followed: %+v", res.Findings)
	}
}

const skipperRouteGroup = `
apiVersion: zalando.org/v1
kind: RouteGroup
metadata: {name: web, namespace: prod}
spec:
  tls:
    - hosts: [app.example.com]
      secretName: web-tls
`

// Skipper's RouteGroup keeps the Secret in spec.tls[].secretName, in the
// namespace of the RouteGroup, the same shape as an Ingress.
func TestSkipperRouteGroupResolvesToCertificate(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+skipperRouteGroup).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "RouteGroup" {
		t.Fatalf("want one PQC004 on the RouteGroup, got %+v", res.Findings)
	}
	if !strings.Contains(got[0].Message, "spec.tls[0].secretName") {
		t.Errorf("message should name the field path: %s", got[0].Message)
	}
	if res := check.New(check.Options{}).Run(load(t, strongCert+"---"+skipperRouteGroup).Objects); len(res.Findings) != 0 {
		t.Fatalf("a strong Certificate must give no findings, got %+v", res.Findings)
	}
}

func TestControllerCRDWithStrongCertificate(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, strongCert+"---"+traefikRoute).Objects)
	if len(res.Findings) != 0 {
		t.Fatalf("want no findings, got %+v", res.Findings)
	}
}

// A reference nothing explains is reported as unresolved at info level,
// never guessed to be fine or weak.
func TestUnresolvedReference(t *testing.T) {
	res := check.New(check.Options{}).Run(load(t, traefikRoute).Objects)
	got := findRule(res.Findings, check.RuleUnresolvedRef)
	if len(got) != 1 || got[0].Severity != check.SeverityInfo {
		t.Fatalf("want one info-level PQC006, got %+v", res.Findings)
	}
}

func TestSecretNamespacesAreNotMixedUp(t *testing.T) {
	other := strings.ReplaceAll(weakCert, "prod", "staging")
	res := check.New(check.Options{}).Run(load(t, other+"---"+traefikRoute).Objects)
	if len(findRule(res.Findings, check.RuleReferenceWeakKey)) != 0 {
		t.Fatalf("a Certificate in another namespace must not satisfy the reference: %+v", res.Findings)
	}
}

// Gateway API certificateRefs may name a Secret in another namespace.
func TestGatewayCrossNamespaceCertificateRef(t *testing.T) {
	gw := `
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: gw, namespace: infra}
spec:
  gatewayClassName: x
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - {name: web-tls, namespace: prod}
`
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+gw).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || got[0].Kind != "Gateway" {
		t.Fatalf("want PQC004 on the Gateway via the cross-namespace ref, got %+v", res.Findings)
	}
}

// Istio does not say in which namespace credentialName lives. A unique name
// match elsewhere is used but called out, and an ambiguous one is not guessed.
func TestIstioCredentialNameNamespace(t *testing.T) {
	gw := `
apiVersion: networking.istio.io/v1
kind: Gateway
metadata: {name: gw, namespace: apps}
spec:
  servers:
    - port: {number: 443, name: https, protocol: HTTPS}
      tls: {mode: SIMPLE, credentialName: web-tls}
      hosts: ["*"]
`
	istioNS := strings.ReplaceAll(weakCert, "prod", "istio-system")
	res := check.New(check.Options{}).Run(load(t, istioNS+"---"+gw).Objects)
	got := findRule(res.Findings, check.RuleReferenceWeakKey)
	if len(got) != 1 || !strings.Contains(got[0].Message, "matched by Secret name only") {
		t.Fatalf("want one PQC004 flagged as name-only match, got %+v", res.Findings)
	}

	second := strings.ReplaceAll(weakCert, "prod", "other")
	res = check.New(check.Options{}).Run(load(t, istioNS+"---"+second+"---"+gw).Objects)
	if len(findRule(res.Findings, check.RuleReferenceWeakKey)) != 0 {
		t.Fatalf("an ambiguous match must not be resolved: %+v", res.Findings)
	}
	if len(findRule(res.Findings, check.RuleUnresolvedRef)) != 1 {
		t.Fatalf("an ambiguous match must be reported as unresolved: %+v", res.Findings)
	}
}

// An Ingress that cert-manager owns is reported through its annotations and
// the Certificate, not a third time through the Secret reference.
func TestShimOwnedIngressIsNotReportedTwice(t *testing.T) {
	ing := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
  annotations: {cert-manager.io/cluster-issuer: ca}
spec:
  tls: [{hosts: [a.example.com], secretName: web-tls}]
`
	res := check.New(check.Options{}).Run(load(t, weakCert+"---"+ing).Objects)
	if n := len(findRule(res.Findings, check.RuleReferenceWeakKey)); n != 0 {
		t.Fatalf("want no PQC004 for a shim-owned Ingress, got %d: %+v", n, res.Findings)
	}
	if len(findRule(res.Findings, check.RuleAnnotationKey)) != 1 || len(findRule(res.Findings, check.RuleCertificateKey)) != 1 {
		t.Fatalf("want one PQC002 and one PQC001, got %+v", res.Findings)
	}
}

func TestHTTP01SolverRouteIsIgnored(t *testing.T) {
	route := `
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: cm-acme-http-solver-x
  namespace: prod
  annotations: {cert-manager.io/issuer-name: ca}
  ownerReferences:
    - {apiVersion: acme.cert-manager.io/v1, kind: Challenge, name: c, uid: "1"}
spec: {}
`
	res := check.New(check.Options{}).Run(load(t, route).Objects)
	if len(res.Findings) != 0 {
		t.Fatalf("solver routes created by cert-manager must not be flagged: %+v", res.Findings)
	}
}

func TestInvalidSizeAnnotation(t *testing.T) {
	ing := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
  annotations: {cert-manager.io/cluster-issuer: ca, cert-manager.io/private-key-algorithm: ECDSA, cert-manager.io/private-key-size: three-eighty-four}
spec:
  tls: [{hosts: [a.example.com], secretName: web-tls}]
`
	res := check.New(check.Options{}).Run(load(t, ing).Objects)
	if len(findRule(res.Findings, check.RuleInvalidAnnotation)) != 1 {
		t.Fatalf("want one PQC007, got %+v", res.Findings)
	}
}

// --- Secret inspection with real certificates -----------------------------

func selfSigned(t *testing.T, key crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "web.example.com"},
		DNSNames:     []string{"web.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func secretManifest(certPEM string) string {
	// stringData keeps the test readable. No private key is included.
	return "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata: {name: web-tls, namespace: prod}\nstringData:\n  tls.crt: |\n" +
		indent(certPEM, "    ") + "\n"
}

func indent(s, p string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := range lines {
		lines[i] = p + lines[i]
	}
	return strings.Join(lines, "\n")
}

func TestSecretInspection(t *testing.T) {
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		key      crypto.Signer
		profile  check.Profile
		wantWeak bool
	}{
		{"RSA 2048 baseline", rsa2048, check.ProfileBaseline, true},
		{"ECDSA P-384 baseline", p384, check.ProfileBaseline, false},
		{"ECDSA P-256 baseline", p256, check.ProfileBaseline, false},
		{"ECDSA P-384 strict", p384, check.ProfileStrict, false},
		{"ECDSA P-256 strict", p256, check.ProfileStrict, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := load(t, traefikRoute+"\n---\n"+secretManifest(selfSigned(t, tc.key)))
			res := check.New(check.Options{Profile: tc.profile, Secrets: f}).Run(f.Objects)
			got := findRule(res.Findings, check.RuleReferenceWeakKey)
			if (len(got) == 1) != tc.wantWeak {
				t.Fatalf("wantWeak=%v, findings: %+v", tc.wantWeak, res.Findings)
			}
			if len(findRule(res.Findings, check.RuleUnresolvedRef)) != 0 {
				t.Errorf("a readable Secret must resolve the reference: %+v", res.Findings)
			}
		})
	}
}

func TestSecretWithoutCertificateIsUnresolvedNotFatal(t *testing.T) {
	f := load(t, traefikRoute+"\n---\n"+"apiVersion: v1\nkind: Secret\nmetadata: {name: web-tls, namespace: prod}\ndata: {}\n")
	res := check.New(check.Options{Secrets: f}).Run(f.Objects)
	if len(findRule(res.Findings, check.RuleUnresolvedRef)) != 1 {
		t.Fatalf("want one PQC006, got %+v", res.Findings)
	}
}
