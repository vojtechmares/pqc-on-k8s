package check_test

import (
	"strings"
	"testing"

	"pqc-on-k8s.dev/cli/internal/check"
)

func hybridFindings(t *testing.T, manifest string) []check.Finding {
	t.Helper()
	return findRule(run(t, check.ProfileBaseline, manifest).Findings, check.RuleHybridRuledOut)
}

func TestALBIngressSSLPolicy(t *testing.T) {
	ing := func(annotations string) string {
		return `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: prod
  annotations:
    alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:eu-west-1:111122223333:certificate/1
` + annotations + `
spec:
  ingressClassName: alb
  rules: [{host: web.example.com}]
`
	}
	for ann, want := range map[string]int{
		"": 1,
		"    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-TLS13-1-2-2021-06":        1,
		"    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09": 0,
	} {
		got := hybridFindings(t, ing(ann))
		if len(got) != want {
			t.Errorf("%q: want %d PQC009, got %+v", ann, want, got)
		}
		if want == 1 && ann == "" && !strings.Contains(got[0].Message, "ELBSecurityPolicy-2016-08") {
			t.Errorf("want the message to name the default policy, got %q", got[0].Message)
		}
	}
	// An Ingress of another controller, or an ALB without HTTPS, is not checked.
	other := strings.Replace(ing(""), "ingressClassName: alb", "ingressClassName: nginx", 1)
	plain := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: prod}
spec:
  ingressClassName: alb
  rules: [{host: web.example.com}]
`
	for _, m := range []string{other, plain} {
		if got := hybridFindings(t, m); len(got) != 0 {
			t.Errorf("want no PQC009, got %+v", got)
		}
	}
}

func TestNLBServiceSSLPolicy(t *testing.T) {
	svc := func(policy string) string {
		ann := ""
		if policy != "" {
			ann = "\n    service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy: " + policy
		}
		return `
apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: prod
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-ssl-cert: arn:aws:acm:eu-west-1:111122223333:certificate/1` + ann + `
spec:
  type: LoadBalancer
  ports: [{port: 443}]
`
	}
	for policy, want := range map[string]int{"": 1, "ELBSecurityPolicy-TLS13-1-2-2021-06": 1, "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09": 0} {
		if got := hybridFindings(t, svc(policy)); len(got) != want {
			t.Errorf("%q: want %d PQC009, got %+v", policy, want, got)
		}
	}
	plain := "apiVersion: v1\nkind: Service\nmetadata: {name: api, namespace: prod}\nspec: {ports: [{port: 80}]}\n"
	if res := run(t, check.ProfileBaseline, plain); res.Scanned != 0 {
		t.Errorf("want a Service without a TLS listener out of scope, got scanned=%d", res.Scanned)
	}
}

func TestAWSClassAndGatewayPolicies(t *testing.T) {
	icp := `
apiVersion: elbv2.k8s.aws/v1beta1
kind: IngressClassParams
metadata: {name: alb}
spec: {sslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06}
`
	lbc := `
apiVersion: gateway.k8s.aws/v1beta1
kind: LoadBalancerConfiguration
metadata: {name: web, namespace: prod}
spec:
  listenerConfigurations:
    - {protocolPort: "HTTPS:443", sslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06}
    - {protocolPort: "HTTPS:8443", sslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09}
    - {protocolPort: "HTTP:80"}
`
	for name, m := range map[string]string{"IngressClassParams": icp, "LoadBalancerConfiguration": lbc} {
		if got := hybridFindings(t, m); len(got) != 1 {
			t.Errorf("%s: want one PQC009, got %+v", name, got)
		}
	}
}
