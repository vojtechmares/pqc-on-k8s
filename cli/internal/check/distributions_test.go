package check_test

import (
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"pqc-on-k8s.dev/cli/internal/check"
)

func TestClusterRootCA(t *testing.T) {
	cm := func(ns, certPEM string) string {
		return `
apiVersion: v1
kind: ConfigMap
metadata: {name: kube-root-ca.crt, namespace: ` + ns + `}
data:
  ca.crt: |
` + indent(certPEM, "    ") + "\n"
	}
	rsaCA := selfSigned(t, rsaKey(t, 2048))
	p256CA := selfSigned(t, ecKey(t, elliptic.P256()))

	res := run(t, check.ProfileBaseline, cm("kube-system", rsaCA))
	got := findRule(res.Findings, check.RuleClusterKey)
	if len(got) != 1 || !strings.Contains(got[0].Message, "pods use this CA to verify the API server") {
		t.Fatalf("want one PQC012 for an RSA 2048 cluster CA, got %+v", res.Findings)
	}
	if res := run(t, check.ProfileBaseline, cm("kube-system", p256CA)); len(res.Findings) != 0 {
		t.Errorf("baseline: want a P-256 CA to pass, got %+v", res.Findings)
	}
	if got := findRule(run(t, check.ProfileStrict, cm("kube-system", p256CA)).Findings, check.RuleClusterKey); len(got) != 1 {
		t.Errorf("strict: want PQC012 for a P-256 CA, got %+v", got)
	}
	// Kubernetes publishes the same ConfigMap in every namespace. One is enough.
	if res := run(t, check.ProfileBaseline, cm("prod", rsaCA)); res.Scanned != 0 {
		t.Errorf("want the copy outside kube-system out of scope, got scanned=%d", res.Scanned)
	}
}

func TestK0sWorkerConfig(t *testing.T) {
	cm := func(labels, kubelet string) string {
		return `
apiVersion: v1
kind: ConfigMap
metadata:
  name: worker-config-default-1.37
  namespace: kube-system
  labels: {` + labels + `}
data:
  kubeletConfiguration: '` + kubelet + `'
`
	}
	const label = "k0s.k0sproject.io/worker-profile: default"
	for kubelet, want := range map[string]int{
		`{"tlsMinVersion":"VersionTLS12"}`:     0,
		`{"tlsCurvePreferences":[23,29]}`:      1,
		`{"tlsCurvePreferences":[4588,29,23]}`: 0,
	} {
		if got := findRule(run(t, check.ProfileBaseline, cm(label, kubelet)).Findings, check.RuleHybridRuledOut); len(got) != want {
			t.Errorf("%s: want %d PQC009, got %+v", kubelet, want, got)
		}
	}
	if res := run(t, check.ProfileBaseline, cm("app: other", `{"tlsCurvePreferences":[23]}`)); res.Scanned != 0 {
		t.Errorf("want a ConfigMap without the worker profile label out of scope, got scanned=%d", res.Scanned)
	}
}

func TestK0sClusterConfig(t *testing.T) {
	file := `
apiVersion: k0s.k0sproject.io/v1beta1
kind: ClusterConfig
metadata: {name: k0s, namespace: kube-system}
spec:
  api:
    address: 10.0.0.10
    extraArgs:
      tls-curve-preferences: "23,29"
  scheduler:
    rawArgs: ["--tls-curve-preferences=23"]
  workerProfiles:
    - name: hardened
      values:
        tlsCurvePreferences: [29]
`
	res := run(t, check.ProfileBaseline, file)
	if got := findRule(res.Findings, check.RuleHybridRuledOut); len(got) != 3 {
		t.Errorf("want PQC009 for the API server, the scheduler and the worker profile, got %+v", got)
	}
	if got := findRule(res.Findings, check.RuleAtRest); len(got) != 1 {
		t.Errorf("want PQC013 without encryption-provider-config, got %+v", got)
	}

	encrypted := `
apiVersion: k0s.k0sproject.io/v1beta1
kind: ClusterConfig
metadata: {name: k0s, namespace: kube-system}
spec:
  api:
    extraArgs:
      encryption-provider-config: /etc/k0s/encryption.yaml
      tls-curve-preferences: "4588,29"
`
	if res := run(t, check.ProfileBaseline, encrypted); len(res.Findings) != 0 {
		t.Errorf("want no findings, got %+v", res.Findings)
	}
	// The copy k0s keeps in the cluster has no spec.api.
	clusterWide := "apiVersion: k0s.k0sproject.io/v1beta1\nkind: ClusterConfig\nmetadata: {name: k0s, namespace: kube-system}\nspec:\n  network: {provider: kuberouter}\n"
	if res := run(t, check.ProfileBaseline, clusterWide); res.Scanned != 1 || len(res.Findings) != 0 {
		t.Errorf("want the cluster-wide copy scanned without findings, got scanned=%d %+v", res.Scanned, res.Findings)
	}
}

func TestTalosDocuments(t *testing.T) {
	rsaCA := selfSigned(t, rsaKey(t, 2048))
	p384CA := selfSigned(t, ecKey(t, elliptic.P384()))
	key32 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	docs := `
apiVersion: v1alpha1
kind: KubeAPIServerConfig
extraArgs:
  tls-curve-preferences: ["23", "29"]
---
apiVersion: v1alpha1
kind: KubeSchedulerConfig
extraArgs:
  tls-curve-preferences: "4588,29"
---
apiVersion: v1alpha1
kind: KubeletConfig
config:
  tlsCurvePreferences: [23]
---
apiVersion: v1alpha1
kind: KubeEtcdEncryptionConfig
config:
  resources:
    - resources: [secrets]
      providers:
        - identity: {}
        - secretbox:
            keys: [{name: key2, secret: ` + key32 + `}]
---
apiVersion: v1alpha1
kind: KubeAPIServerCAConfig
issuingCA:
  cert: |
` + indent(rsaCA, "    ") + `
acceptedCAs:
  - |
` + indent(p384CA, "    ") + `
`
	res := run(t, check.ProfileBaseline, docs)
	if res.Scanned != 5 {
		t.Fatalf("want all five Talos documents scanned, got %d", res.Scanned)
	}
	if got := findRule(res.Findings, check.RuleHybridRuledOut); len(got) != 2 {
		t.Errorf("want PQC009 for the API server and the kubelet, got %+v", got)
	}
	if got := findRule(res.Findings, check.RuleAtRest); len(got) != 1 || !strings.HasPrefix(got[0].Message, "config: ") {
		t.Errorf("want one PQC013 for identity first, got %+v", got)
	}
	if got := findRule(res.Findings, check.RuleClusterKey); len(got) != 1 || !strings.Contains(got[0].Message, "issuingCA.cert") {
		t.Errorf("want one PQC012 for the RSA 2048 issuing CA, got %+v", got)
	}
}

func TestTalosMachineConfig(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cfg := `
version: v1alpha1
machine:
  type: controlplane
  ca:
    crt: ` + b64(selfSigned(t, edKey)) + `
  kubelet:
    extraConfig:
      tlsCurvePreferences: [23]
cluster:
  ca:
    crt: ` + b64(selfSigned(t, ecKey(t, elliptic.P256()))) + `
  etcd:
    ca:
      crt: ` + b64(selfSigned(t, rsaKey(t, 2048))) + `
  apiServer:
    extraArgs:
      tls-curve-preferences: "23"
`
	res := run(t, check.ProfileBaseline, cfg)
	if res.Scanned != 1 {
		t.Fatalf("want the machine configuration recognised, got scanned=%d", res.Scanned)
	}
	if got := findRule(res.Findings, check.RuleHybridRuledOut); len(got) != 2 {
		t.Errorf("want PQC009 for the API server and the kubelet, got %+v", got)
	}
	got := findRule(res.Findings, check.RuleClusterKey)
	if len(got) != 1 || !strings.Contains(got[0].Message, "cluster.etcd.ca.crt") || got[0].Kind != check.KindTalosMachineConfig {
		t.Errorf("baseline: want one PQC012 for the RSA 2048 etcd CA, got %+v", got)
	}
	if got := findRule(run(t, check.ProfileStrict, cfg).Findings, check.RuleClusterKey); len(got) != 3 {
		t.Errorf("strict: want PQC012 for the Ed25519, P-256 and RSA 2048 CAs, got %+v", got)
	}
}
