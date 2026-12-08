package check

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Behaviour says what cert-manager does with annotations on a kind.
type Behaviour int

const (
	// BehaviourNone means the kind carries no cert-manager annotations of
	// interest (for example the Certificate itself, or a TLS-only CRD).
	BehaviourNone Behaviour = iota
	// BehaviourShim means cert-manager's ingress-shim or gateway-shim reads
	// the cert-manager.io annotations and creates Certificates from them.
	BehaviourShim
	// BehaviourIgnored means cert-manager does not read annotations on this
	// kind, so cert-manager.io annotations on it have no effect.
	BehaviourIgnored
)

// SecretRef is a reference from a resource to a TLS Secret.
type SecretRef struct {
	Namespace string
	Name      string
	// Path is the field path of the reference, used in messages. For a
	// well-known Secret it names what uses the Secret instead.
	Path string
	// NamespaceGuess is set when the namespace of the Secret is not
	// stated by the resource and had to be assumed.
	NamespaceGuess bool
	// Keys are the Secret data keys that may hold the certificate, tried in
	// order. Empty means tls.crt. Only keys in CertificateKeys are allowed.
	Keys []string
	// WellKnown marks a Secret that a component creates under a fixed name,
	// rather than one the resource names. It may not exist, so a missing
	// one is not reported, and it is only read with --inspect-secrets.
	WellKnown bool
	// Fix replaces the generic remediation when the Secret is weak.
	Fix string
}

// CertificateKeys are the only Secret data keys the scanner reads. None of
// them holds a private key.
var CertificateKeys = []string{"tls.crt", "ca-cert.pem"}

// IsCertificateKey reports whether a Secret data key may be read.
func IsCertificateKey(k string) bool { return slices.Contains(CertificateKeys, k) }

// Issue is a finding produced by a kind specific check.
type Issue struct {
	Rule     string
	Severity Severity
	Message  string
	Fix      string
}

// ListQuery narrows what the cluster lists for a kind.
type ListQuery struct {
	FieldSelector string
	LabelSelector string
}

// KindSpec describes one resource kind the scanner understands.
type KindSpec struct {
	Group string
	Kind  string
	// Controller names the ingress controller or API that owns the kind.
	Controller string
	Behaviour  Behaviour
	// TLSRefs extracts the TLS Secrets the resource points at, if any.
	TLSRefs func(o *unstructured.Unstructured) []SecretRef
	// Checks runs the rules that are specific to the kind, if any.
	Checks func(o *unstructured.Unstructured, p Profile) []Issue
	// Select, when set, keeps only the objects of the kind that are in
	// scope. The others are neither counted nor checked.
	Select func(o *unstructured.Unstructured) bool
	// Queries, when set, replace listing every object of the kind in a
	// cluster with one list call per query. Select still applies.
	Queries []ListQuery
}

// Well-known group names.
const (
	GroupCertManager = "cert-manager.io"
	GroupGatewayAPI  = "gateway.networking.k8s.io"
	GroupNetworking  = "networking.k8s.io"
)

// Registry lists every kind the scanner inspects. The order is stable.
//
// Coverage notes:
//   - Kong, HAProxy, Cilium, Envoy Gateway, NGINX Gateway Fabric, GKE Gateway
//     and AWS Load Balancer Controller use the standard Ingress and Gateway
//     API resources for TLS, so they are covered by the standard entries.
//   - Traefik CRDs exist under two API groups; both are listed.
func Registry() []KindSpec {
	return append([]KindSpec{
		{Group: GroupCertManager, Kind: "Certificate", Controller: "cert-manager"},

		{Group: GroupNetworking, Kind: "Ingress", Controller: "Ingress API", Behaviour: BehaviourShim, TLSRefs: ingressRefs, Checks: ingressChecks},
		{Group: GroupGatewayAPI, Kind: "Gateway", Controller: "Gateway API", Behaviour: BehaviourShim, TLSRefs: listenerRefs},
		{Group: GroupGatewayAPI, Kind: "ListenerSet", Controller: "Gateway API", Behaviour: BehaviourShim, TLSRefs: listenerRefs},
		{Group: "gateway.networking.x-k8s.io", Kind: "XListenerSet", Controller: "Gateway API", Behaviour: BehaviourShim, TLSRefs: listenerRefs},
		{Group: GroupGatewayAPI, Kind: "HTTPRoute", Controller: "Gateway API", Behaviour: BehaviourIgnored},
		{Group: GroupGatewayAPI, Kind: "GRPCRoute", Controller: "Gateway API", Behaviour: BehaviourIgnored},

		{Group: "traefik.io", Kind: "IngressRoute", Controller: "Traefik", Behaviour: BehaviourIgnored, TLSRefs: nestedSecretName("spec", "tls", "secretName")},
		{Group: "traefik.io", Kind: "IngressRouteTCP", Controller: "Traefik", Behaviour: BehaviourIgnored, TLSRefs: nestedSecretName("spec", "tls", "secretName")},
		{Group: "traefik.io", Kind: "TLSStore", Controller: "Traefik", TLSRefs: nestedSecretName("spec", "defaultCertificate", "secretName")},
		{Group: "traefik.containo.us", Kind: "IngressRoute", Controller: "Traefik (legacy group)", Behaviour: BehaviourIgnored, TLSRefs: nestedSecretName("spec", "tls", "secretName")},
		{Group: "traefik.containo.us", Kind: "IngressRouteTCP", Controller: "Traefik (legacy group)", Behaviour: BehaviourIgnored, TLSRefs: nestedSecretName("spec", "tls", "secretName")},
		{Group: "traefik.containo.us", Kind: "TLSStore", Controller: "Traefik (legacy group)", TLSRefs: nestedSecretName("spec", "defaultCertificate", "secretName")},

		{Group: "projectcontour.io", Kind: "HTTPProxy", Controller: "Contour", Behaviour: BehaviourIgnored, TLSRefs: contourRefs},
		{Group: "cilium.io", Kind: "CiliumNetworkPolicy", Controller: "Cilium", Behaviour: BehaviourIgnored, TLSRefs: ciliumPolicyRefs},
		{Group: "cilium.io", Kind: "CiliumClusterwideNetworkPolicy", Controller: "Cilium", Behaviour: BehaviourIgnored, TLSRefs: ciliumPolicyRefs},
		{Group: "ingress.pomerium.io", Kind: "Pomerium", Controller: "Pomerium", Behaviour: BehaviourIgnored, TLSRefs: pomeriumRefs},
		{Group: "networking.istio.io", Kind: "Gateway", Controller: "Istio", Behaviour: BehaviourIgnored, TLSRefs: istioGatewayRefs, Checks: istioGatewayChecks},
		// Deprecated by Kong since KIC 3.5 in favour of Gateway API, still served by KIC 3.x.
		// UDPIngress has no TLS field. KongCertificate is not listed, its secretRef path is unconfirmed.
		{Group: "configuration.konghq.com", Kind: "TCPIngress", Controller: "Kong", Behaviour: BehaviourIgnored, TLSRefs: ingressRefs},
		{Group: "apisix.apache.org", Kind: "ApisixTls", Controller: "Apache APISIX", Behaviour: BehaviourIgnored, TLSRefs: apisixRefs},
		{Group: "apisix.apache.org", Kind: "ApisixRoute", Controller: "Apache APISIX", Behaviour: BehaviourIgnored},
		{Group: "k8s.nginx.org", Kind: "VirtualServer", Controller: "NGINX Ingress Controller (F5)", Behaviour: BehaviourIgnored, TLSRefs: nestedSecretName("spec", "tls", "secret")},
		{Group: "getambassador.io", Kind: "Host", Controller: "Emissary-ingress", Behaviour: BehaviourIgnored, TLSRefs: emissaryRefs},
		{Group: "getambassador.io", Kind: "TLSContext", Controller: "Emissary-ingress", Behaviour: BehaviourIgnored, TLSRefs: emissaryTLSContextRefs},
		{Group: "citrix.com", Kind: "Listener", Controller: "Citrix ingress controller", Behaviour: BehaviourIgnored, TLSRefs: citrixListenerRefs},
		{Group: "cis.f5.com", Kind: "TLSProfile", Controller: "F5 BIG-IP Container Ingress Services", Behaviour: BehaviourIgnored, TLSRefs: f5TLSProfileRefs},
		{Group: "ako.vmware.com", Kind: "HostRule", Controller: "VMware Avi Kubernetes Operator", Behaviour: BehaviourIgnored, TLSRefs: aviHostRuleRefs},
		{Group: "zalando.org", Kind: "RouteGroup", Controller: "Skipper", Behaviour: BehaviourIgnored, TLSRefs: ingressRefs},
	}, slices.Concat(meshRegistry(), platformRegistry(), distributionRegistry(), servicesRegistry())...)
}

var byGroupKind = sync.OnceValue(func() map[string]KindSpec {
	m := map[string]KindSpec{}
	for _, s := range Registry() {
		m[s.Group+"/"+s.Kind] = s
	}
	return m
})

// Lookup finds the spec for a group and kind.
func Lookup(group, kind string) (KindSpec, bool) {
	s, ok := byGroupKind()[group+"/"+kind]
	return s, ok
}

func ingressRefs(o *unstructured.Unstructured) []SecretRef {
	tls, _, _ := unstructured.NestedSlice(o.Object, "spec", "tls")
	var refs []SecretRef
	for i, t := range tls {
		m, ok := t.(map[string]interface{})
		if !ok {
			continue
		}
		if name, _ := m["secretName"].(string); name != "" {
			refs = append(refs, SecretRef{Namespace: o.GetNamespace(), Name: name, Path: fmt.Sprintf("spec.tls[%d].secretName", i)})
		}
	}
	return refs
}

// listenerRefs handles Gateway, ListenerSet and XListenerSet: Secret
// references in spec.listeners[].tls.certificateRefs[].
func listenerRefs(o *unstructured.Unstructured) []SecretRef {
	listeners, _, _ := unstructured.NestedSlice(o.Object, "spec", "listeners")
	var refs []SecretRef
	for i, l := range listeners {
		lm, ok := l.(map[string]interface{})
		if !ok {
			continue
		}
		tls, _ := lm["tls"].(map[string]interface{})
		certRefs, _ := tls["certificateRefs"].([]interface{})
		for j, c := range certRefs {
			cm, ok := c.(map[string]interface{})
			if !ok {
				continue
			}
			// Defaults per the Gateway API: kind Secret, group core.
			if k, _ := cm["kind"].(string); k != "" && k != "Secret" {
				continue
			}
			if g, _ := cm["group"].(string); g != "" {
				continue
			}
			name, _ := cm["name"].(string)
			if name == "" {
				continue
			}
			ns, _ := cm["namespace"].(string)
			if ns == "" {
				ns = o.GetNamespace()
			}
			refs = append(refs, SecretRef{Namespace: ns, Name: name, Path: fmt.Sprintf("spec.listeners[%d].tls.certificateRefs[%d]", i, j)})
		}
	}
	return refs
}

// nestedSecretName reads a single secret name at a fixed path and assumes
// the namespace of the resource itself.
func nestedSecretName(path ...string) func(*unstructured.Unstructured) []SecretRef {
	return func(o *unstructured.Unstructured) []SecretRef {
		name, found, _ := unstructured.NestedString(o.Object, path...)
		if !found || name == "" {
			return nil
		}
		return []SecretRef{{Namespace: o.GetNamespace(), Name: name, Path: strings.Join(path, ".")}}
	}
}

// contourRefs reads spec.virtualhost.tls.secretName. Contour allows a
// "namespace/name" form for TLS certificate delegation.
func contourRefs(o *unstructured.Unstructured) []SecretRef {
	name, found, _ := unstructured.NestedString(o.Object, "spec", "virtualhost", "tls", "secretName")
	if !found || name == "" {
		return nil
	}
	ref := SecretRef{Namespace: o.GetNamespace(), Name: name, Path: "spec.virtualhost.tls.secretName"}
	if ns, n, ok := strings.Cut(name, "/"); ok {
		ref.Namespace, ref.Name = ns, n
	}
	return []SecretRef{ref}
}

// istioGatewayRefs reads spec.servers[].tls.credentialName. Istio resolves
// the Secret in the namespace of the gateway workload, which the Gateway
// resource does not state, so the namespace is a guess.
func istioGatewayRefs(o *unstructured.Unstructured) []SecretRef {
	servers, _, _ := unstructured.NestedSlice(o.Object, "spec", "servers")
	var refs []SecretRef
	for i, s := range servers {
		sm, ok := s.(map[string]interface{})
		if !ok {
			continue
		}
		tls, _ := sm["tls"].(map[string]interface{})
		if name, _ := tls["credentialName"].(string); name != "" {
			refs = append(refs, SecretRef{
				Namespace:      o.GetNamespace(),
				Name:           name,
				Path:           fmt.Sprintf("spec.servers[%d].tls.credentialName", i),
				NamespaceGuess: true,
			})
		}
	}
	return refs
}

// apisixRefs reads spec.secret.{name,namespace} of an ApisixTls.
func apisixRefs(o *unstructured.Unstructured) []SecretRef {
	name, found, _ := unstructured.NestedString(o.Object, "spec", "secret", "name")
	if !found || name == "" {
		return nil
	}
	ns, _, _ := unstructured.NestedString(o.Object, "spec", "secret", "namespace")
	if ns == "" {
		ns = o.GetNamespace()
	}
	return []SecretRef{{Namespace: ns, Name: name, Path: "spec.secret"}}
}

// pomeriumRefs reads spec.certificates of the cluster scoped Pomerium resource.
// Each entry is documented as a Secret of type TLS in the form "namespace/name".
// An entry without a namespace is invalid for Pomerium and is skipped.
// spec.caSecrets holds CA certificates and is not followed.
func pomeriumRefs(o *unstructured.Unstructured) []SecretRef {
	certs, _, _ := unstructured.NestedSlice(o.Object, "spec", "certificates")
	var refs []SecretRef
	for i, c := range certs {
		s, _ := c.(string)
		ns, name, ok := strings.Cut(s, "/")
		if !ok || ns == "" || name == "" {
			continue
		}
		refs = append(refs, SecretRef{Namespace: ns, Name: name, Path: fmt.Sprintf("spec.certificates[%d]", i)})
	}
	return refs
}

// ciliumPolicyRefs reads the server-side TLS Secret of Cilium network policies:
// terminatingTLS.secret in every toPorts[] of the ingress and egress rules, in
// spec and in each element of specs. Cilium documents it as the server-side TLS
// parameters applied to connections terminated by the L7 proxy.
// originatingTLS is client-side TLS towards the upstream and is not followed.
// The secret namespace is optional and "context of use determines the default",
// so when it is left out the namespace is a guess.
func ciliumPolicyRefs(o *unstructured.Unstructured) []SecretRef {
	var refs []SecretRef
	if spec, ok := o.Object["spec"].(map[string]interface{}); ok {
		refs = append(refs, ciliumRuleRefs(o, "spec", spec)...)
	}
	specs, _ := o.Object["specs"].([]interface{})
	for i, s := range specs {
		if sm, ok := s.(map[string]interface{}); ok {
			refs = append(refs, ciliumRuleRefs(o, fmt.Sprintf("specs[%d]", i), sm)...)
		}
	}
	return refs
}

func ciliumRuleRefs(o *unstructured.Unstructured, prefix string, rule map[string]interface{}) []SecretRef {
	var refs []SecretRef
	for _, dir := range []string{"ingress", "egress"} {
		rules, _ := rule[dir].([]interface{})
		for i, r := range rules {
			rm, _ := r.(map[string]interface{})
			ports, _ := rm["toPorts"].([]interface{})
			for j, p := range ports {
				pm, _ := p.(map[string]interface{})
				tls, _ := pm["terminatingTLS"].(map[string]interface{})
				sec, _ := tls["secret"].(map[string]interface{})
				name, _ := sec["name"].(string)
				if name == "" {
					continue
				}
				ns, _ := sec["namespace"].(string)
				guess := ns == ""
				if guess {
					ns = o.GetNamespace()
				}
				refs = append(refs, SecretRef{
					Namespace:      ns,
					Name:           name,
					Path:           fmt.Sprintf("%s.%s[%d].toPorts[%d].terminatingTLS.secret", prefix, dir, i, j),
					NamespaceGuess: guess,
				})
			}
		}
	}
	return refs
}

// emissaryTLSContextRefs reads spec.secret of an Emissary TLSContext. The field
// is a plain string and its namespace syntax was not confirmed, so the namespace
// is a guess. spec.ca_secret and spec.crl_secret hold CA material and are not
// server certificates, so they are not followed.
func emissaryTLSContextRefs(o *unstructured.Unstructured) []SecretRef {
	name, found, _ := unstructured.NestedString(o.Object, "spec", "secret")
	if !found || name == "" {
		return nil
	}
	return []SecretRef{{Namespace: o.GetNamespace(), Name: name, Path: "spec.secret", NamespaceGuess: true}}
}

// emissaryRefs reads spec.tlsSecret.{name,namespace} of an Emissary Host.
func emissaryRefs(o *unstructured.Unstructured) []SecretRef {
	name, found, _ := unstructured.NestedString(o.Object, "spec", "tlsSecret", "name")
	if !found || name == "" {
		return nil
	}
	ns, _, _ := unstructured.NestedString(o.Object, "spec", "tlsSecret", "namespace")
	if ns == "" {
		ns = o.GetNamespace()
	}
	return []SecretRef{{Namespace: ns, Name: name, Path: "spec.tlsSecret"}}
}

// citrixListenerRefs reads spec.certificates[].secret of a Citrix Listener. The
// CRD says the namespace defaults to the namespace of the Listener. An entry
// that names a certificate preconfigured on the ADC has no Secret and is skipped.
func citrixListenerRefs(o *unstructured.Unstructured) []SecretRef {
	certs, _, _ := unstructured.NestedSlice(o.Object, "spec", "certificates")
	var refs []SecretRef
	for i, c := range certs {
		cm, _ := c.(map[string]interface{})
		name, _, _ := unstructured.NestedString(cm, "secret", "name")
		if name == "" {
			continue
		}
		ns, _, _ := unstructured.NestedString(cm, "secret", "namespace")
		if ns == "" {
			ns = o.GetNamespace()
		}
		refs = append(refs, SecretRef{Namespace: ns, Name: name, Path: fmt.Sprintf("spec.certificates[%d].secret", i)})
	}
	return refs
}

// f5TLSProfileRefs reads spec.tls.clientSSL and spec.tls.clientSSLs of an F5
// BIG-IP Container Ingress Services TLSProfile. They hold BIG-IP profile paths or
// Kubernetes Secret names, and spec.tls.reference says which: "bigip", "secret"
// or "hybrid". F5's own examples use the singular clientSSL for a Secret name. A
// value with a slash is a BIG-IP path and is skipped. The documentation does not
// say which namespace the Secret is read from, so the namespace of the
// TLSProfile is a guess. serverSSL and serverSSLs are backend certificates and
// are not followed.
func f5TLSProfileRefs(o *unstructured.Unstructured) []SecretRef {
	ref, _, _ := unstructured.NestedString(o.Object, "spec", "tls", "reference")
	if ref != "secret" && ref != "hybrid" {
		return nil
	}
	var refs []SecretRef
	add := func(n, path string) {
		if n == "" || strings.Contains(n, "/") {
			return
		}
		refs = append(refs, SecretRef{Namespace: o.GetNamespace(), Name: n, Path: path, NamespaceGuess: true})
	}
	single, _, _ := unstructured.NestedString(o.Object, "spec", "tls", "clientSSL")
	add(single, "spec.tls.clientSSL")
	names, _, _ := unstructured.NestedStringSlice(o.Object, "spec", "tls", "clientSSLs")
	for i, n := range names {
		add(n, fmt.Sprintf("spec.tls.clientSSLs[%d]", i))
	}
	return refs
}

// aviHostRuleRefs reads spec.virtualhost.tls.sslKeyCertificate of a VMware Avi
// Kubernetes Operator HostRule, and its alternateCertificate. Type "ref" names an
// object in the Avi controller and is skipped. Type "secret" names a Kubernetes
// Secret. The documentation does not say which namespace the Secret is read
// from, so the namespace of the HostRule is a guess.
func aviHostRuleRefs(o *unstructured.Unstructured) []SecretRef {
	const base = "spec.virtualhost.tls.sslKeyCertificate"
	cert, found, _ := unstructured.NestedMap(o.Object, "spec", "virtualhost", "tls", "sslKeyCertificate")
	if !found {
		return nil
	}
	var refs []SecretRef
	add := func(m map[string]interface{}, path string) {
		if t, _ := m["type"].(string); t != "secret" {
			return
		}
		if n, _ := m["name"].(string); n != "" {
			refs = append(refs, SecretRef{Namespace: o.GetNamespace(), Name: n, Path: path, NamespaceGuess: true})
		}
	}
	add(cert, base)
	if alt, ok := cert["alternateCertificate"].(map[string]interface{}); ok {
		add(alt, base+".alternateCertificate")
	}
	return refs
}
