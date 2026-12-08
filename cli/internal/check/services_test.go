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

func TestCloudNativePGGroups(t *testing.T) {
	cluster := func(params string) string {
		return `
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: {name: db, namespace: prod}
spec:
  instances: 3
  postgresql:
    parameters:
      max_connections: 200
` + params
	}
	for params, want := range map[string]int{
		"":                                      1,
		"      ssl_groups: X25519:prime256v1\n": 1,
		"      ssl_groups: X25519MLKEM768:X25519:prime256v1\n":                               0,
		"      ssl_groups: X25519MLKEM768:X25519\n      ssl_max_protocol_version: TLSv1.2\n": 1,
	} {
		if got := hybridFindings(t, cluster(params)); len(got) != want {
			t.Errorf("%q: want %d PQC009, got %+v", params, want, got)
		}
	}
}

func TestStrimziAndRabbitMQProtocols(t *testing.T) {
	kafka := func(protocols string) string {
		return `
apiVersion: kafka.strimzi.io/v1
kind: Kafka
metadata: {name: events, namespace: prod}
spec:
  kafka:
    config:
      ssl.enabled.protocols: ` + protocols + `
`
	}
	for protocols, want := range map[string]int{`"TLSv1.2"`: 1, `"TLSv1.2,TLSv1.3"`: 0, `[TLSv1.2, TLSv1.3]`: 0} {
		if got := hybridFindings(t, kafka(protocols)); len(got) != want {
			t.Errorf("Kafka %s: want %d PQC009, got %+v", protocols, want, got)
		}
	}
	rabbit := func(conf string) string {
		return `
apiVersion: rabbitmq.com/v1beta1
kind: RabbitmqCluster
metadata: {name: broker, namespace: prod}
spec:
  rabbitmq:
    additionalConfig: |
      listeners.ssl.default = 5671
` + conf
	}
	for conf, want := range map[string]int{
		"": 0,
		"      ssl_options.versions.1 = tlsv1.2\n":                                         1,
		"      ssl_options.versions.1 = tlsv1.3\n      ssl_options.versions.2 = tlsv1.2\n": 0,
	} {
		if got := hybridFindings(t, rabbit(conf)); len(got) != want {
			t.Errorf("RabbitMQ %q: want %d PQC009, got %+v", conf, want, got)
		}
	}
}

func TestEnvoyGatewayTLS(t *testing.T) {
	ep := func(tls string) string {
		return `
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: {name: proxy, namespace: envoy-gateway-system}
spec:
  backendTLS:
` + tls
	}
	for tls, want := range map[string]int{
		"    maxVersion: \"1.2\"\n":                                   1,
		"    ecdhCurves: [X25519, P-256]\n":                           1,
		"    ecdhCurves: [X25519MLKEM768, X25519]\n":                  0,
		"    minVersion: \"1.2\"\n    ecdhCurves: [X25519MLKEM768]\n": 0,
	} {
		if got := hybridFindings(t, ep(tls)); len(got) != want {
			t.Errorf("EnvoyProxy %q: want %d PQC009, got %+v", tls, want, got)
		}
	}
	ctp := `
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata: {name: web, namespace: prod}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: web}]
  tls: {ecdhCurves: [P-256]}
`
	got := hybridFindings(t, ctp)
	if len(got) != 1 || !strings.Contains(got[0].Message, "from clients") {
		t.Errorf("ClientTrafficPolicy: want one PQC009 for TLS from clients, got %+v", got)
	}
}

func TestTraefikTLS(t *testing.T) {
	st := `
apiVersion: traefik.io/v1alpha1
kind: ServersTransport
metadata: {name: backend, namespace: prod}
spec: {serverName: backend.prod.svc, maxVersion: VersionTLS12}
`
	opt := `
apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata: {name: default, namespace: prod}
spec: {minVersion: VersionTLS12, curvePreferences: [X25519, CurveP256]}
`
	good := `
apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata: {name: default, namespace: prod}
spec: {minVersion: VersionTLS12, curvePreferences: [X25519MLKEM768, X25519]}
`
	for m, want := range map[string]int{st: 1, opt: 1, good: 0} {
		if got := hybridFindings(t, m); len(got) != want {
			t.Errorf("want %d PQC009, got %+v", want, got)
		}
	}
}
