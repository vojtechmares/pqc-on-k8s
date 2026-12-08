package check_test

import (
	"crypto/elliptic"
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
