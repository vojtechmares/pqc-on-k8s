package check

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// meshRegistry lists the kinds of service meshes, of encryption between nodes
// and clusters, and the workload kinds whose pod templates carry mesh
// annotations or pod certificates.
//
// Linkerd has no custom resource with a setting covered here: its proxies
// negotiate the hybrid key exchange by default from 2.19, and the only ways
// around its mTLS are the skip-port annotations on workloads and namespaces.
func meshRegistry() []KindSpec {
	const k8s = "Kubernetes"
	return []KindSpec{
		{Group: "", Kind: "Pod", Controller: k8s, Select: notControlled, Checks: workloadChecks},
		{Group: "apps", Kind: "Deployment", Controller: k8s, Checks: workloadChecks},
		{Group: "apps", Kind: "StatefulSet", Controller: k8s, Checks: workloadChecks},
		{Group: "apps", Kind: "DaemonSet", Controller: k8s, Checks: workloadChecks},
		{Group: "apps", Kind: "ReplicaSet", Controller: k8s, Select: notControlled, Checks: workloadChecks},
		{Group: "batch", Kind: "Job", Controller: k8s, Select: notControlled, Checks: workloadChecks},
		{Group: "batch", Kind: "CronJob", Controller: k8s, Checks: workloadChecks},
		{Group: "", Kind: "Namespace", Controller: k8s, Checks: namespaceChecks},
		{Group: "", Kind: "ConfigMap", Controller: k8s, Select: knownConfigMap, Checks: configMapChecks, TLSRefs: configMapRefs,
			Queries: []ListQuery{
				{FieldSelector: "metadata.name=" + ciliumConfigMap}, {LabelSelector: "istio.io/rev"},
				{FieldSelector: "metadata.name=" + kubeadmConfigMap}, {FieldSelector: "metadata.name=" + kubeletConfigMap},
				{FieldSelector: "metadata.name=" + rootCAConfigMap + ",metadata.namespace=kube-system"},
				{LabelSelector: k0sWorkerProfileLabel},
			}},

		{Group: "security.istio.io", Kind: "PeerAuthentication", Controller: "Istio", Checks: peerAuthenticationChecks},
		{Group: "networking.istio.io", Kind: "DestinationRule", Controller: "Istio", TLSRefs: destinationRuleRefs},
		{Group: "consul.hashicorp.com", Kind: "Mesh", Controller: "Consul", Checks: consulMeshChecks},
		{Group: "consul.hashicorp.com", Kind: "ProxyDefaults", Controller: "Consul", Checks: consulModeChecks},
		{Group: "consul.hashicorp.com", Kind: "ServiceDefaults", Controller: "Consul", Checks: consulModeChecks},
		{Group: "kuma.io", Kind: "MeshTLS", Controller: "Kuma", Checks: kumaMeshTLSChecks},
		{Group: "crd.projectcalico.org", Kind: "FelixConfiguration", Controller: "Calico", Checks: calicoChecks},
		{Group: "projectcalico.org", Kind: "FelixConfiguration", Controller: "Calico", Checks: calicoChecks},
		{Group: "submariner.io", Kind: "Submariner", Controller: "Submariner", Checks: submarinerChecks},
		{Group: "skupper.io", Kind: "Link", Controller: "Skupper", TLSRefs: nestedSecretName("spec", "tlsCredentials")},
		{Group: "skupper.io", Kind: "Listener", Controller: "Skupper", TLSRefs: nestedSecretName("spec", "tlsCredentials")},
		{Group: "skupper.io", Kind: "Connector", Controller: "Skupper", TLSRefs: nestedSecretName("spec", "tlsCredentials")},
		{Group: "skupper.io", Kind: "RouterAccess", Controller: "Skupper", TLSRefs: nestedSecretName("spec", "tlsCredentials")},
	}
}

// notControlled drops objects that a controller owns, such as the Pods of a
// ReplicaSet, the ReplicaSets of a Deployment and the Jobs of a CronJob. Their
// template is checked once, on the owner. The mirror Pods of static Pods,
// such as kube-apiserver, name their Node as controller; a Node has no
// template, so they are kept.
func notControlled(o *unstructured.Unstructured) bool {
	for _, r := range o.GetOwnerReferences() {
		if r.Controller != nil && *r.Controller && r.Kind != "Node" {
			return false
		}
	}
	return true
}

// --- Workloads -------------------------------------------------------------

// podTemplate returns the annotations and the pod spec of a Pod or of the pod
// template of a workload, with the field path of the spec.
func podTemplate(o *unstructured.Unstructured) (map[string]string, map[string]interface{}, string) {
	var path []string
	switch o.GetKind() {
	case "Pod":
		spec, _, _ := unstructured.NestedMap(o.Object, "spec")
		return o.GetAnnotations(), spec, "spec"
	case "CronJob":
		path = []string{"spec", "jobTemplate", "spec", "template"}
	default:
		path = []string{"spec", "template"}
	}
	ann, _, _ := unstructured.NestedStringMap(o.Object, append(append([]string{}, path...), "metadata", "annotations")...)
	spec, _, _ := unstructured.NestedMap(o.Object, append(append([]string{}, path...), "spec")...)
	return ann, spec, strings.Join(path, ".") + ".spec"
}

// bypassAnnotations are the pod annotations with which a mesh lets traffic
// skip its proxy, so that mesh mTLS does not protect it.
var bypassAnnotations = []struct{ mesh, key string }{
	{"Istio", "traffic.sidecar.istio.io/excludeInboundPorts"},
	{"Istio", "traffic.sidecar.istio.io/excludeOutboundPorts"},
	{"Istio", "traffic.sidecar.istio.io/excludeOutboundIPRanges"},
	{"Linkerd", "config.linkerd.io/skip-inbound-ports"},
	{"Linkerd", "config.linkerd.io/skip-outbound-ports"},
	{"Consul", "consul.hashicorp.com/transparent-proxy-exclude-inbound-ports"},
	{"Consul", "consul.hashicorp.com/transparent-proxy-exclude-outbound-ports"},
	{"Consul", "consul.hashicorp.com/transparent-proxy-exclude-outbound-cidrs"},
	{"Kuma", "traffic.kuma.io/exclude-inbound-ports"},
	{"Kuma", "traffic.kuma.io/exclude-outbound-ports"},
	{"Kuma", "traffic.kuma.io/exclude-inbound-ips"},
	{"Kuma", "traffic.kuma.io/exclude-outbound-ips"},
}

const bypassFix = "remove the exclusion, or make sure the application encrypts that traffic itself"

func bypassIssues(ann map[string]string, where string, linkerdOnly bool) []Issue {
	var out []Issue
	for _, b := range bypassAnnotations {
		if linkerdOnly && b.mesh != "Linkerd" {
			continue
		}
		v := strings.TrimSpace(ann[b.key])
		if v == "" {
			continue
		}
		out = append(out, Issue{
			Rule:     RuleMeshBypass,
			Severity: SeverityWarning,
			Message:  fmt.Sprintf("%s annotation %s=%q sends this traffic past the %s proxy, so mesh mTLS does not protect it", where, b.key, v, b.mesh),
			Fix:      bypassFix,
		})
	}
	return out
}

func workloadChecks(o *unstructured.Unstructured, p Profile) []Issue {
	ann, spec, specPath := podTemplate(o)
	where := "pod template"
	if o.GetKind() == "Pod" {
		where = "pod"
	}
	out := bypassIssues(ann, where, false)
	out = append(out, podCertificateIssues(spec, specPath, p)...)
	return append(out, controlPlaneIssues(spec, specPath)...)
}

// Linkerd copies its config annotations from the namespace to the pods it
// injects, when the pod does not set them itself.
func namespaceChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	return bypassIssues(o.GetAnnotations(), "namespace", true)
}

// podCertificateKeys maps the keyType values of a podCertificate projected
// volume source to keys. Kubernetes accepts no other values.
var podCertificateKeys = map[string]Key{
	"RSA3072":   {Algorithm: AlgRSA, Size: 3072},
	"RSA4096":   {Algorithm: AlgRSA, Size: 4096},
	"ECDSAP256": {Algorithm: AlgECDSA, Size: 256},
	"ECDSAP384": {Algorithm: AlgECDSA, Size: 384},
	"ECDSAP521": {Algorithm: AlgECDSA, Size: 521},
	"ED25519":   {Algorithm: AlgEd25519},
}

func podCertificateIssues(spec map[string]interface{}, specPath string, p Profile) []Issue {
	volumes, _ := spec["volumes"].([]interface{})
	var out []Issue
	for i, v := range volumes {
		sources, _, _ := unstructured.NestedSlice(asMap(v), "projected", "sources")
		for j, s := range sources {
			pc, ok := asMap(s)["podCertificate"].(map[string]interface{})
			if !ok {
				continue
			}
			kt, _ := pc["keyType"].(string)
			k, known := podCertificateKeys[kt]
			if !known {
				continue
			}
			if v := EvaluateKey(k, p); !v.OK {
				fix := "set keyType to ECDSAP384, or RSA4096"
				if p == ProfileStrict {
					fix = "set keyType to ECDSAP384"
				}
				out = append(out, Issue{
					Rule:     RuleWorkloadKey,
					Severity: SeverityError,
					Message:  fmt.Sprintf("%s.volumes[%d].projected.sources[%d].podCertificate.keyType %s: %s", specPath, i, j, kt, v.Reason),
					Fix:      fix,
				})
			}
		}
	}
	return out
}

func asMap(v interface{}) map[string]interface{} {
	m, _ := v.(map[string]interface{})
	return m
}

// --- ConfigMaps of Cilium and Istio -----------------------------------------

const ciliumConfigMap = "cilium-config"

// knownConfigMap keeps the Cilium configuration, the Istio mesh
// configuration, which Istio names istio, or istio-<revision>, kubeadm's
// cluster and kubelet configuration, the cluster CA bundle and k0s's worker
// profiles.
func knownConfigMap(o *unstructured.Unstructured) bool {
	return o.GetName() == ciliumConfigMap || isIstioMeshConfig(o) || isKubeadmConfigMap(o) ||
		isRootCAConfigMap(o) || isK0sWorkerConfig(o)
}

func isIstioMeshConfig(o *unstructured.Unstructured) bool {
	n := o.GetName()
	if n != "istio" && !strings.HasPrefix(n, "istio-") {
		return false
	}
	_, found, _ := unstructured.NestedString(o.Object, "data", "mesh")
	return found
}

func configMapChecks(o *unstructured.Unstructured, p Profile) []Issue {
	switch {
	case o.GetName() == ciliumConfigMap:
		return ciliumChecks(o)
	case isKubeadmConfigMap(o):
		return kubeadmConfigMapChecks(o, p)
	case isRootCAConfigMap(o):
		return rootCAChecks(o, p)
	case isK0sWorkerConfig(o):
		return k0sWorkerConfigChecks(o, p)
	}
	return istioMeshChecks(o, p)
}

func configMapRefs(o *unstructured.Unstructured) []SecretRef {
	switch {
	case o.GetName() == ciliumConfigMap:
		return ciliumSecrets(o.GetNamespace())
	case isKubeadmConfigMap(o), isRootCAConfigMap(o), isK0sWorkerConfig(o):
		return nil
	}
	return istioCASecrets(o.GetNamespace())
}

func ciliumChecks(o *unstructured.Unstructured) []Issue {
	v, _, _ := unstructured.NestedString(o.Object, "data", "enable-wireguard")
	if v != "true" {
		return nil
	}
	return []Issue{{
		Rule:     RuleClassicalTunnel,
		Severity: SeverityWarning,
		Message:  "enable-wireguard is true: Cilium encrypts traffic between nodes, and across a Cluster Mesh, with WireGuard, using an X25519 key exchange and no pre-shared key, so recorded traffic is open to a future quantum computer",
		Fix:      "for traffic that must stay confidential for years, add a hybrid post-quantum key exchange on top, such as TLS 1.3 with X25519MLKEM768 in the application or a mesh that negotiates it",
	}}
}

// ciliumSecrets are the Secrets Cilium's Helm chart creates for Hubble and
// Cluster Mesh, in the namespace of cilium-config.
func ciliumSecrets(ns string) []SecretRef {
	const fix = "the Helm chart's default method (helm) creates RSA 2048 keys; set hubble.tls.auto.method or clustermesh.apiserver.tls.auto.method to certmanager with privateKey algorithm ECDSA and size 384, or provide your own certificates"
	var refs []SecretRef
	for _, s := range []struct{ name, user string }{
		{"hubble-server-certs", "Cilium's Hubble server"},
		{"hubble-relay-server-certs", "Cilium's Hubble Relay server"},
		{"hubble-relay-client-certs", "Cilium's Hubble Relay client"},
		{"hubble-metrics-server-certs", "Cilium's Hubble metrics server"},
		{"clustermesh-apiserver-server-cert", "Cilium's Cluster Mesh API server"},
		{"clustermesh-apiserver-admin-cert", "Cilium's Cluster Mesh admin client"},
		{"clustermesh-apiserver-remote-cert", "Cilium's Cluster Mesh remote client"},
		{"clustermesh-apiserver-local-cert", "Cilium's Cluster Mesh local client"},
	} {
		refs = append(refs, SecretRef{Namespace: ns, Name: s.name, Path: s.user, WellKnown: true, Fix: fix})
	}
	return refs
}

// istioCASecrets are the Secrets istiod signs workload certificates with: a
// plugged-in CA in cacerts, or else its self-signed CA in istio-ca-secret.
func istioCASecrets(ns string) []SecretRef {
	const fix = "plug in a CA with an ECDSA P-384 or RSA 4096 key in the cacerts Secret"
	return []SecretRef{
		{Namespace: ns, Name: "cacerts", Path: "istiod's plugged-in CA", Keys: []string{"ca-cert.pem", "tls.crt"}, WellKnown: true, Fix: fix},
		{Namespace: ns, Name: "istio-ca-secret", Path: "istiod's self-signed CA", Keys: []string{"ca-cert.pem"}, WellKnown: true, Fix: fix},
	}
}

// meshConfig is the part of Istio's MeshConfig that the checks read.
type meshConfig struct {
	DefaultConfig struct {
		// Values are strings, but an unquoted number in the YAML must not
		// make the whole configuration unreadable.
		ProxyMetadata map[string]interface{} `json:"proxyMetadata"`
	} `json:"defaultConfig"`
	TLSDefaults struct {
		EcdhCurves []string `json:"ecdhCurves"`
	} `json:"tlsDefaults"`
}

// istioWorkloadKey works out the key Istio's sidecars generate for their
// workload certificates from the mesh-wide proxy metadata: RSA with
// WORKLOAD_RSA_KEY_SIZE bits (default 2048), or ECDSA when
// ECC_SIGNATURE_ALGORITHM is ECDSA, on the curve in ECC_CURVE (P256 unless
// it is P384). ok is false when the settings are not understood.
func istioWorkloadKey(md map[string]string) (k Key, ok bool) {
	switch alg := md["ECC_SIGNATURE_ALGORITHM"]; alg {
	case "ECDSA":
		if md["ECC_CURVE"] == "P384" {
			return Key{Algorithm: AlgECDSA, Size: 384}, true
		}
		return Key{Algorithm: AlgECDSA, Size: 256}, true
	case "":
		size := 2048
		if raw, set := md["WORKLOAD_RSA_KEY_SIZE"]; set {
			n, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil {
				return Key{}, false
			}
			size = n
		}
		return Key{Algorithm: AlgRSA, Size: size}, true
	default:
		return Key{}, false
	}
}

func istioMeshChecks(o *unstructured.Unstructured, p Profile) []Issue {
	raw, _, _ := unstructured.NestedString(o.Object, "data", "mesh")
	var mc meshConfig
	if err := yaml.Unmarshal([]byte(raw), &mc); err != nil {
		return nil // istiod rejects it too, nothing to judge
	}
	md := map[string]string{}
	for k, v := range mc.DefaultConfig.ProxyMetadata {
		md[k] = fmt.Sprint(v)
	}
	var out []Issue
	if k, ok := istioWorkloadKey(md); ok {
		if v := EvaluateKey(k, p); !v.OK {
			fix := "set ECC_SIGNATURE_ALGORITHM: ECDSA and ECC_CURVE: P384 in meshConfig.defaultConfig.proxyMetadata"
			if p != ProfileStrict {
				fix += ", or WORKLOAD_RSA_KEY_SIZE: 4096"
			}
			out = append(out, Issue{
				Rule:     RuleWorkloadKey,
				Severity: SeverityError,
				Message: "data.mesh defaultConfig.proxyMetadata: " + v.Reason + ". Istio sidecars generate their workload certificate keys " +
					"from it. A pod's proxy.istio.io/config annotation or a ProxyConfig can override it, and ztunnel does not use it",
				Fix: fix,
			})
		}
	}
	if c := mc.TLSDefaults.EcdhCurves; len(c) > 0 && !hasHybridGroup(c) {
		out = append(out, Issue{
			Rule:     RuleHybridRuledOut,
			Severity: SeverityWarning,
			Message:  fmt.Sprintf("meshConfig.tlsDefaults.ecdhCurves is %s, with no hybrid post-quantum group, so gateways and TLS origination that use the mesh defaults never negotiate X25519MLKEM768", strings.Join(c, ", ")),
			Fix:      "put X25519MLKEM768 first in the list, or remove the list to use Envoy's default, which includes it from Envoy 1.40 (Istio 1.32)",
		})
	}
	return out
}

// hasHybridGroup reports whether a list of TLS groups names an ML-KEM hybrid.
func hasHybridGroup(groups []string) bool {
	for _, g := range groups {
		if strings.Contains(strings.ToUpper(g), "MLKEM") {
			return true
		}
	}
	return false
}

// --- Istio ------------------------------------------------------------------

func peerAuthenticationChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	var out []Issue
	add := func(path, mode string) {
		var what string
		switch mode {
		case "PERMISSIVE":
			what = "accept plaintext as well as mTLS"
		case "DISABLE":
			what = "do not use mTLS"
		default:
			return
		}
		out = append(out, Issue{
			Rule:     RuleMeshBypass,
			Severity: SeverityWarning,
			Message:  fmt.Sprintf("%s is %s: the workloads it selects %s", path, mode, what),
			Fix:      "set the mode to STRICT once every client of these workloads sends mTLS",
		})
	}
	mode, _, _ := unstructured.NestedString(o.Object, "spec", "mtls", "mode")
	add("spec.mtls.mode", mode)
	ports, _, _ := unstructured.NestedMap(o.Object, "spec", "portLevelMtls")
	keys := make([]string, 0, len(ports))
	for k := range ports {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, port := range keys {
		m, _ := asMap(ports[port])["mode"].(string)
		add(fmt.Sprintf("spec.portLevelMtls[%s].mode", port), m)
	}
	return out
}

// istioGatewayChecks flags gateway TLS settings that rule out the hybrid key
// exchange: a maximum TLS version below 1.3, or an ecdhCurves list without a
// hybrid group. Istio added ecdhCurves to the Gateway in 1.32.
func istioGatewayChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	servers, _, _ := unstructured.NestedSlice(o.Object, "spec", "servers")
	var out []Issue
	for i, s := range servers {
		tls := asMap(asMap(s)["tls"])
		if tls == nil {
			continue
		}
		switch maxV, _ := tls["maxProtocolVersion"].(string); maxV {
		case "TLSV1_0", "TLSV1_1", "TLSV1_2":
			out = append(out, Issue{
				Rule:     RuleHybridRuledOut,
				Severity: SeverityWarning,
				Message:  fmt.Sprintf("spec.servers[%d].tls.maxProtocolVersion is %s, and the hybrid post-quantum key exchange needs TLS 1.3", i, maxV),
				Fix:      "remove maxProtocolVersion or set it to TLSV1_3",
			})
		}
		curves := stringSlice(tls["ecdhCurves"])
		if len(curves) > 0 && !hasHybridGroup(curves) {
			out = append(out, Issue{
				Rule:     RuleHybridRuledOut,
				Severity: SeverityWarning,
				Message:  fmt.Sprintf("spec.servers[%d].tls.ecdhCurves is %s, with no hybrid post-quantum group, so X25519MLKEM768 is never negotiated", i, strings.Join(curves, ", ")),
				Fix:      "put X25519MLKEM768 first in ecdhCurves",
			})
		}
	}
	return out
}

func stringSlice(v interface{}) []string {
	l, _ := v.([]interface{})
	var out []string
	for _, e := range l {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// destinationRuleRefs reads the client certificate Secrets of a
// DestinationRule, in trafficPolicy.tls.credentialName and its port level
// settings, for the rule and each subset. Istio reads them from the
// namespace of the proxy that uses them, which the rule does not state.
func destinationRuleRefs(o *unstructured.Unstructured) []SecretRef {
	var refs []SecretRef
	add := func(tp map[string]interface{}, path string) {
		if name, _ := asMap(tp["tls"])["credentialName"].(string); name != "" {
			refs = append(refs, SecretRef{Namespace: o.GetNamespace(), Name: name, Path: path + ".tls.credentialName", NamespaceGuess: true})
		}
		pls, _ := tp["portLevelSettings"].([]interface{})
		for i, pl := range pls {
			if name, _ := asMap(asMap(pl)["tls"])["credentialName"].(string); name != "" {
				refs = append(refs, SecretRef{Namespace: o.GetNamespace(), Name: name,
					Path: fmt.Sprintf("%s.portLevelSettings[%d].tls.credentialName", path, i), NamespaceGuess: true})
			}
		}
	}
	tp, _, _ := unstructured.NestedMap(o.Object, "spec", "trafficPolicy")
	add(tp, "spec.trafficPolicy")
	subsets, _, _ := unstructured.NestedSlice(o.Object, "spec", "subsets")
	for i, s := range subsets {
		add(asMap(asMap(s)["trafficPolicy"]), fmt.Sprintf("spec.subsets[%d].trafficPolicy", i))
	}
	return refs
}

// --- Consul -----------------------------------------------------------------

// consulMeshChecks follows Consul's post-quantum documentation (Consul 2.1 and
// newer): mesh mTLS uses X25519MLKEM768 when tlsMinVersion is TLSv1_3 in both
// directions, or when ecdhCurves names it and TLS 1.3 is allowed. Without that
// the sidecars stay classical: Consul's guide says an unset outgoing maximum
// "can otherwise default to TLS 1.2", and the Envoy versions Consul ships do not
// offer the group by default.
func consulMeshChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	var reasons []string
	for _, dir := range []string{"incoming", "outgoing"} {
		d, _, _ := unstructured.NestedMap(o.Object, "spec", "tls", dir)
		minV, _ := d["tlsMinVersion"].(string)
		maxV, _ := d["tlsMaxVersion"].(string)
		curves := stringSlice(d["ecdhCurves"])
		path := "spec.tls." + dir
		maxAllows13 := maxV == "TLSv1_3" || (dir == "incoming" && (maxV == "" || maxV == "TLS_AUTO"))
		switch {
		case maxV == "TLSv1_0" || maxV == "TLSv1_1" || maxV == "TLSv1_2":
			reasons = append(reasons, fmt.Sprintf("%s.tlsMaxVersion is %s, and the hybrid key exchange needs TLS 1.3", path, maxV))
		case len(curves) > 0 && !hasHybridGroup(curves):
			reasons = append(reasons, fmt.Sprintf("%s.ecdhCurves is %s, with no hybrid post-quantum group", path, strings.Join(curves, ", ")))
		case minV == "TLSv1_3":
		case hasHybridGroup(curves) && maxAllows13:
		default:
			reasons = append(reasons, fmt.Sprintf("%s does not set tlsMinVersion TLSv1_3", path))
		}
	}
	if len(reasons) == 0 {
		return nil
	}
	return []Issue{{
		Rule:     RuleHybridRuledOut,
		Severity: SeverityWarning,
		Message:  "mesh mTLS stays on a classical key exchange: " + strings.Join(reasons, "; "),
		Fix:      "on Consul 2.1 or newer, set tlsMinVersion and tlsMaxVersion to TLSv1_3 in spec.tls.incoming and spec.tls.outgoing, and set ecdhCurves to X25519MLKEM768, X25519 or leave it empty",
	}}
}

func consulModeChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	mode, _, _ := unstructured.NestedString(o.Object, "spec", "mutualTLSMode")
	if mode != "permissive" {
		return nil
	}
	return []Issue{{
		Rule:     RuleMeshBypass,
		Severity: SeverityWarning,
		Message:  "spec.mutualTLSMode is permissive: the sidecars accept connections without mTLS",
		Fix:      "set mutualTLSMode to strict, or leave it unset, once every client is in the mesh",
	}}
}

// --- Kuma and Kong Mesh -------------------------------------------------------

// kumaMeshTLSChecks reads the rules of a MeshTLS policy, and the from entries
// that Kuma 2.x also accepts.
func kumaMeshTLSChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	var out []Issue
	for _, list := range []string{"rules", "from"} {
		entries, _, _ := unstructured.NestedSlice(o.Object, "spec", list)
		for i, e := range entries {
			def := asMap(asMap(e)["default"])
			path := fmt.Sprintf("spec.%s[%d].default", list, i)
			if mode, _ := def["mode"].(string); mode == "Permissive" {
				out = append(out, Issue{
					Rule:     RuleMeshBypass,
					Severity: SeverityWarning,
					Message:  path + ".mode is Permissive: the data plane proxies accept plaintext as well as mTLS",
					Fix:      "set mode to Strict once every client is in the mesh",
				})
			}
			if maxV, _, _ := unstructured.NestedString(def, "tlsVersion", "max"); maxV == "TLS10" || maxV == "TLS11" || maxV == "TLS12" {
				out = append(out, Issue{
					Rule:     RuleHybridRuledOut,
					Severity: SeverityWarning,
					Message:  fmt.Sprintf("%s.tlsVersion.max is %s, and the hybrid post-quantum key exchange needs TLS 1.3", path, maxV),
					Fix:      "set tlsVersion.max to TLS13 or TLSAuto",
				})
			}
		}
	}
	return out
}

// --- Encryption between nodes and clusters -----------------------------------

func calicoChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	var on []string
	for _, f := range []string{"wireguardEnabled", "wireguardEnabledV6"} {
		if v, _, _ := unstructured.NestedBool(o.Object, "spec", f); v {
			on = append(on, "spec."+f)
		}
	}
	if len(on) == 0 {
		return nil
	}
	return []Issue{{
		Rule:     RuleClassicalTunnel,
		Severity: SeverityWarning,
		Message:  strings.Join(on, " and ") + " is true: Calico encrypts traffic between nodes with WireGuard, using an X25519 key exchange and no pre-shared key, so recorded traffic is open to a future quantum computer",
		Fix:      "for traffic that must stay confidential for years, add a hybrid post-quantum key exchange on top, such as TLS 1.3 with X25519MLKEM768 in the application or a mesh that negotiates it",
	}}
}

func submarinerChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	driver, _, _ := unstructured.NestedString(o.Object, "spec", "cableDriver")
	if driver != "vxlan" {
		return nil
	}
	return []Issue{{
		Rule:     RuleMeshBypass,
		Severity: SeverityWarning,
		Message:  "spec.cableDriver is vxlan, which Submariner documents as an un-encrypted tunnel between the clusters",
		Fix:      "use the libreswan or wireguard cable driver, or make sure the network between the clusters is encrypted by other means",
	}}
}
