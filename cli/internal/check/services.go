package check

import (
	"fmt"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// servicesRegistry covers TLS settings of load balancers, databases, message
// brokers and gateways that rule out the hybrid post-quantum key exchange.
// The checks report settings that are visible in the resources; the TLS
// library a server is built with is not.
func servicesRegistry() []KindSpec {
	return []KindSpec{
		{Group: "", Kind: "Service", Controller: "AWS Load Balancer Controller", Select: isAWSTLSService, Checks: awsServiceChecks},
		{Group: "elbv2.k8s.aws", Kind: "IngressClassParams", Controller: "AWS Load Balancer Controller", Checks: ingressClassParamsChecks},
		{Group: "gateway.k8s.aws", Kind: "LoadBalancerConfiguration", Controller: "AWS Load Balancer Controller", Checks: awsLBConfigurationChecks},

		{Group: "postgresql.cnpg.io", Kind: "Cluster", Controller: "CloudNativePG", Checks: cnpgChecks},
		{Group: "kafka.strimzi.io", Kind: "Kafka", Controller: "Strimzi", Checks: strimziChecks},
		{Group: "rabbitmq.com", Kind: "RabbitmqCluster", Controller: "RabbitMQ Cluster Operator", Checks: rabbitmqChecks},

		{Group: "gateway.envoyproxy.io", Kind: "EnvoyProxy", Controller: "Envoy Gateway", Checks: envoyProxyChecks},
		{Group: "gateway.envoyproxy.io", Kind: "ClientTrafficPolicy", Controller: "Envoy Gateway", Checks: clientTrafficPolicyChecks},
		{Group: "traefik.io", Kind: "ServersTransport", Controller: "Traefik", Checks: traefikTLSChecks},
		{Group: "traefik.io", Kind: "TLSOption", Controller: "Traefik", Checks: traefikTLSChecks},
		{Group: "traefik.containo.us", Kind: "ServersTransport", Controller: "Traefik (legacy group)", Checks: traefikTLSChecks},
		{Group: "traefik.containo.us", Kind: "TLSOption", Controller: "Traefik (legacy group)", Checks: traefikTLSChecks},
	}
}

func hybridRuledOut(msg, fix string) []Issue {
	return []Issue{{Rule: RuleHybridRuledOut, Severity: SeverityWarning, Message: msg, Fix: fix}}
}

// --- AWS Load Balancer Controller ---------------------------------------------

const (
	albSSLPolicy    = "alb.ingress.kubernetes.io/ssl-policy"
	nlbSSLCert      = "service.beta.kubernetes.io/aws-load-balancer-ssl-cert"
	nlbSSLPolicy    = "service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy"
	awsDefaultPol   = "ELBSecurityPolicy-2016-08"
	awsPQExample    = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
	awsPolicyFix    = "use an Elastic Load Balancing security policy with PQ in its name, such as " + awsPQExample + ", which AWS documents as offering hybrid post-quantum key exchange"
	awsDefaultCause = "the AWS Load Balancer Controller then uses its default, " + awsDefaultPol + ", unless its --default-ssl-policy flag sets another"
)

// isPQPolicy reports whether an Elastic Load Balancing security policy offers
// post-quantum key exchange: AWS puts PQ in the names of those policies.
func isPQPolicy(name string) bool {
	return strings.Contains(name, "-PQ-")
}

func isALBIngress(o *unstructured.Unstructured) bool {
	class, _, _ := unstructured.NestedString(o.Object, "spec", "ingressClassName")
	return class == "alb" || o.GetAnnotations()["kubernetes.io/ingress.class"] == "alb"
}

// albTerminatesTLS: an ALB Ingress gets an HTTPS listener from a certificate
// ARN, from certificate discovery through spec.tls hosts, or from an HTTPS
// entry in listen-ports.
func albTerminatesTLS(o *unstructured.Unstructured) bool {
	ann := o.GetAnnotations()
	tls, _, _ := unstructured.NestedSlice(o.Object, "spec", "tls")
	return strings.TrimSpace(ann["alb.ingress.kubernetes.io/certificate-arn"]) != "" || len(tls) > 0 ||
		strings.Contains(ann["alb.ingress.kubernetes.io/listen-ports"], "HTTPS")
}

// ingressChecks applies to the Ingress kind. Only Ingresses of the AWS Load
// Balancer Controller have a TLS policy setting that the scanner checks.
func ingressChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	if !isALBIngress(o) || !albTerminatesTLS(o) {
		return nil
	}
	pol := strings.TrimSpace(o.GetAnnotations()[albSSLPolicy])
	switch {
	case pol == "":
		return hybridRuledOut("the Application Load Balancer has an HTTPS listener and no "+albSSLPolicy+" annotation: "+awsDefaultCause+
			", or an IngressClassParams sslPolicy applies. That default has no post-quantum key exchange", awsPolicyFix)
	case !isPQPolicy(pol):
		return hybridRuledOut(fmt.Sprintf("%s is %s, a security policy without post-quantum key exchange", albSSLPolicy, pol), awsPolicyFix)
	}
	return nil
}

func ingressClassParamsChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	pol, _, _ := unstructured.NestedString(o.Object, "spec", "sslPolicy")
	if pol = strings.TrimSpace(pol); pol == "" || isPQPolicy(pol) {
		return nil
	}
	return hybridRuledOut(fmt.Sprintf("spec.sslPolicy is %s, a security policy without post-quantum key exchange, for every Ingress of this class", pol), awsPolicyFix)
}

func isAWSTLSService(o *unstructured.Unstructured) bool {
	return strings.TrimSpace(o.GetAnnotations()[nlbSSLCert]) != ""
}

func awsServiceChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	pol := strings.TrimSpace(o.GetAnnotations()[nlbSSLPolicy])
	switch {
	case pol == "":
		return hybridRuledOut("the Network Load Balancer has a TLS listener and no "+nlbSSLPolicy+" annotation: "+awsDefaultCause+
			". That default has no post-quantum key exchange", awsPolicyFix)
	case !isPQPolicy(pol):
		return hybridRuledOut(fmt.Sprintf("%s is %s, a security policy without post-quantum key exchange", nlbSSLPolicy, pol), awsPolicyFix)
	}
	return nil
}

func awsLBConfigurationChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	lcs, _, _ := unstructured.NestedSlice(o.Object, "spec", "listenerConfigurations")
	var out []Issue
	for i, lc := range lcs {
		m := asMap(lc)
		pp, _ := m["protocolPort"].(string)
		pol, _ := m["sslPolicy"].(string)
		if !(strings.HasPrefix(pp, "HTTPS:") || strings.HasPrefix(pp, "TLS:")) || pol == "" || isPQPolicy(pol) {
			continue
		}
		out = append(out, hybridRuledOut(fmt.Sprintf("spec.listenerConfigurations[%d] (%s): sslPolicy is %s, a security policy without post-quantum key exchange", i, pp, pol), awsPolicyFix)...)
	}
	return out
}

// --- Databases and message brokers --------------------------------------------

// tls12OrLower matches TLS version names that cap a connection below 1.3,
// as PostgreSQL spells them.
var tls12OrLower = regexp.MustCompile(`(?i)^TLSv1(\.[012])?$`)

func cnpgChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	// The CRD holds strings, but a manifest given with -f may not.
	params, _, _ := unstructured.NestedMap(o.Object, "spec", "postgresql", "parameters")
	param := func(k string) string {
		if v, ok := params[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
		return ""
	}
	const fix = "with PostgreSQL 18 and OpenSSL 3.5 or newer in the image, set spec.postgresql.parameters.ssl_groups to X25519MLKEM768:X25519:prime256v1"
	if maxV := param("ssl_max_protocol_version"); tls12OrLower.MatchString(maxV) {
		return hybridRuledOut("spec.postgresql.parameters.ssl_max_protocol_version is "+maxV+", and the hybrid key exchange needs TLS 1.3",
			"remove ssl_max_protocol_version, or set it to TLSv1.3")
	}
	groups := param("ssl_groups")
	if groups == "" {
		groups = param("ssl_ecdh_curve")
	}
	switch {
	case groups == "":
		return hybridRuledOut("spec.postgresql.parameters sets no ssl_groups, so PostgreSQL offers its own default, X25519:prime256v1 in PostgreSQL 18, "+
			"which has no hybrid post-quantum group whatever OpenSSL would offer", fix)
	case !hasHybridGroup(strings.Split(groups, ":")):
		return hybridRuledOut("spec.postgresql.parameters.ssl_groups is "+groups+", with no hybrid post-quantum group", fix)
	}
	return nil
}

func strimziChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	cfg, _, _ := unstructured.NestedMap(o.Object, "spec", "kafka", "config")
	raw, ok := cfg["ssl.enabled.protocols"]
	if !ok {
		return nil
	}
	var protocols []string
	switch v := raw.(type) {
	case string:
		protocols = strings.Split(v, ",")
	case []interface{}:
		protocols = stringsOf(v)
	}
	for _, p := range protocols {
		if strings.EqualFold(strings.TrimSpace(p), "TLSv1.3") {
			return nil
		}
	}
	return hybridRuledOut(fmt.Sprintf("spec.kafka.config ssl.enabled.protocols is %v, without TLSv1.3, which the hybrid key exchange needs", raw),
		"add TLSv1.3 to ssl.enabled.protocols. Java offers hybrid key exchange from JDK 27 (JEP 527)")
}

var rabbitVersionLine = regexp.MustCompile(`(?m)^\s*ssl_options\.versions\.\d+\s*=\s*(\S+)`)

func rabbitmqChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	conf, _, _ := unstructured.NestedString(o.Object, "spec", "rabbitmq", "additionalConfig")
	ms := rabbitVersionLine.FindAllStringSubmatch(conf, -1)
	if len(ms) == 0 {
		return nil
	}
	var versions []string
	for _, m := range ms {
		if strings.EqualFold(m[1], "tlsv1.3") {
			return nil
		}
		versions = append(versions, m[1])
	}
	return hybridRuledOut("spec.rabbitmq.additionalConfig limits ssl_options.versions to "+strings.Join(versions, ", ")+", without tlsv1.3, which the hybrid key exchange needs",
		"add ssl_options.versions.N = tlsv1.3")
}

// --- Gateways: Envoy Gateway and Traefik --------------------------------------

// envoyTLSIssues checks Envoy Gateway's TLSSettings, which EnvoyProxy
// spec.backendTLS and ClientTrafficPolicy spec.tls inline.
func envoyTLSIssues(tls map[string]interface{}, where, direction string) []Issue {
	if tls == nil {
		return nil
	}
	const fix = "allow TLS 1.3, and put X25519MLKEM768 first in ecdhCurves, keeping X25519 for clients without it, or remove ecdhCurves to use Envoy's default, which includes it from Envoy 1.40"
	if maxV, _ := tls["maxVersion"].(string); maxV == "1.0" || maxV == "1.1" || maxV == "1.2" {
		return hybridRuledOut(fmt.Sprintf("%s.maxVersion is %s, so TLS %s never uses the hybrid key exchange, which needs TLS 1.3", where, maxV, direction), fix)
	}
	if curves := stringsOf(tls["ecdhCurves"]); len(curves) > 0 && !hasHybridGroup(curves) {
		return hybridRuledOut(fmt.Sprintf("%s.ecdhCurves is %s, with no hybrid post-quantum group, so TLS %s never negotiates one", where, strings.Join(curves, ", "), direction), fix)
	}
	return nil
}

func envoyProxyChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	tls, _, _ := unstructured.NestedMap(o.Object, "spec", "backendTLS")
	return envoyTLSIssues(tls, "spec.backendTLS", "to backends")
}

func clientTrafficPolicyChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	tls, _, _ := unstructured.NestedMap(o.Object, "spec", "tls")
	return envoyTLSIssues(tls, "spec.tls", "from clients")
}

// traefikTLSChecks covers ServersTransport (TLS to backends) and TLSOption
// (TLS from clients). Only TLSOption has curvePreferences.
func traefikTLSChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	direction := "to backends"
	if o.GetKind() == "TLSOption" {
		direction = "from clients"
	}
	maxV, _, _ := unstructured.NestedString(o.Object, "spec", "maxVersion")
	if maxV == "VersionTLS10" || maxV == "VersionTLS11" || maxV == "VersionTLS12" {
		return hybridRuledOut(fmt.Sprintf("spec.maxVersion is %s, so TLS %s never uses the hybrid key exchange, which needs TLS 1.3", maxV, direction),
			"remove maxVersion, or set it to VersionTLS13")
	}
	curves, _, _ := unstructured.NestedStringSlice(o.Object, "spec", "curvePreferences")
	if len(curves) > 0 && !hasHybridGroup(curves) {
		return hybridRuledOut(fmt.Sprintf("spec.curvePreferences is %s, with no hybrid post-quantum group, and it replaces Go's default list, which has one", strings.Join(curves, ", ")),
			"add X25519MLKEM768 to curvePreferences, or remove the list")
	}
	return nil
}
