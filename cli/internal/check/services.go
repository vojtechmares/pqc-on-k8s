package check

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// servicesRegistry covers TLS settings of load balancers that rule out the hybrid post-quantum key exchange.
// The checks report settings that are visible in the resources; the TLS
// library a server is built with is not.
func servicesRegistry() []KindSpec {
	return []KindSpec{
		{Group: "", Kind: "Service", Controller: "AWS Load Balancer Controller", Select: isAWSTLSService, Checks: awsServiceChecks},
		{Group: "elbv2.k8s.aws", Kind: "IngressClassParams", Controller: "AWS Load Balancer Controller", Checks: ingressClassParamsChecks},
		{Group: "gateway.k8s.aws", Kind: "LoadBalancerConfiguration", Controller: "AWS Load Balancer Controller", Checks: awsLBConfigurationChecks},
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
