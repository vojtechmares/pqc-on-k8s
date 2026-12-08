package check

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Severity of a finding.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityWarning
	SeverityError
)

func (s Severity) String() string {
	switch s {
	case SeverityError:
		return "error"
	case SeverityWarning:
		return "warning"
	default:
		return "info"
	}
}

// MarshalText makes severities print as words in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ParseSeverity converts a flag value to a Severity.
func ParseSeverity(v string) (Severity, error) {
	switch strings.ToLower(v) {
	case "error":
		return SeverityError, nil
	case "warning", "warn":
		return SeverityWarning, nil
	case "info":
		return SeverityInfo, nil
	}
	return SeverityInfo, fmt.Errorf("unknown severity %q (use info, warning or error)", v)
}

// Rule identifiers. They are stable and documented on the website.
const (
	RuleCertificateKey    = "PQC001" // Certificate spec.privateKey is weak
	RuleAnnotationKey     = "PQC002" // cert-manager annotation on Ingress/Gateway yields a weak key
	RuleAnnotationNoOp    = "PQC003" // cert-manager annotation on a kind cert-manager does not read
	RuleReferenceWeakKey  = "PQC004" // referenced Certificate or Secret holds a weak key
	RuleWeakSignature     = "PQC005" // referenced Secret certificate has a SHA-1 or MD5 signature
	RuleUnresolvedRef     = "PQC006" // TLS Secret reference could not be resolved
	RuleInvalidAnnotation = "PQC007" // unparsable cert-manager annotation value
	RuleMeshBypass        = "PQC008" // traffic can skip mesh or tunnel encryption
	RuleHybridRuledOut    = "PQC009" // TLS settings rule out the hybrid post-quantum key exchange
	RuleClassicalTunnel   = "PQC010" // node or cluster encryption with a classical key exchange only
	RuleWorkloadKey       = "PQC011" // workload certificates get a weak key
	RuleClusterKey        = "PQC012" // control plane, service account or webhook CA key is weak
	RuleAtRest            = "PQC013" // Secrets are not encrypted at rest, or with a short key
	RuleSigningKey        = "PQC014" // image signatures are verified with a weak key
)

// Finding is one problem found on one resource.
type Finding struct {
	RuleID      string   `json:"ruleId"`
	Severity    Severity `json:"severity"`
	APIVersion  string   `json:"apiVersion"`
	Kind        string   `json:"kind"`
	Namespace   string   `json:"namespace,omitempty"`
	Name        string   `json:"name"`
	Controller  string   `json:"controller,omitempty"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation,omitempty"`
}

// Result is the outcome of one scan.
type Result struct {
	Findings []Finding      `json:"findings"`
	Scanned  int            `json:"scanned"`
	ByKind   map[string]int `json:"scannedByKind"`
}

// MaxSeverity returns the highest severity among the findings, and whether
// there were any findings at all.
func (r Result) MaxSeverity() (Severity, bool) {
	if len(r.Findings) == 0 {
		return SeverityInfo, false
	}
	max := SeverityInfo
	for _, f := range r.Findings {
		if f.Severity > max {
			max = f.Severity
		}
	}
	return max, true
}

// ErrSecretNotFound is returned by a SecretSource when the Secret is absent.
var ErrSecretNotFound = errors.New("secret not found")

// TLSSecret is the part of a Secret the scanner reads. The private key is
// deliberately not part of it.
type TLSSecret struct {
	Type    string
	CertPEM []byte
}

// SecretSource fetches individual Secrets by name and returns the certificate
// under the first of keys the Secret has, tls.crt when keys is empty.
// Implementations must never list Secrets, must read only keys for which
// IsCertificateKey is true, and must never return private key material.
type SecretSource interface {
	GetCertificate(namespace, name string, keys []string) (*TLSSecret, error)
}

// Options configure an Engine.
type Options struct {
	Profile Profile
	// Secrets, when non-nil, enables inspection of referenced Secrets.
	Secrets SecretSource
}

// Engine runs the rules over a set of resources.
type Engine struct {
	opts Options
}

// New returns an Engine. An empty profile means baseline.
func New(opts Options) *Engine {
	if opts.Profile == "" {
		opts.Profile = ProfileBaseline
	}
	return &Engine{opts: opts}
}

// certInfo is what the Certificate index keeps about a Certificate.
type certInfo struct {
	obj *unstructured.Unstructured
	key Key
}

// Run evaluates all objects. Objects of kinds the registry does not know are
// counted but otherwise ignored.
func (e *Engine) Run(objs []*unstructured.Unstructured) Result {
	res := Result{ByKind: map[string]int{}}
	certsBySecret := map[string][]certInfo{}

	for _, o := range objs {
		spec, ok := inScope(o)
		if !ok {
			continue
		}
		res.Scanned++
		res.ByKind[spec.Kind]++
		if spec.Group == GroupCertManager && spec.Kind == "Certificate" {
			secret, _, _ := unstructured.NestedString(o.Object, "spec", "secretName")
			if secret != "" {
				k := o.GetNamespace() + "/" + secret
				certsBySecret[k] = append(certsBySecret[k], certInfo{obj: o, key: certificateKey(o)})
			}
		}
	}

	for _, o := range objs {
		spec, ok := inScope(o)
		if !ok {
			continue
		}
		res.Findings = append(res.Findings, e.checkObject(spec, o, certsBySecret)...)
	}

	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.RuleID < b.RuleID
	})
	return res
}

// inScope finds the spec for an object and applies its Select filter.
func inScope(o *unstructured.Unstructured) (KindSpec, bool) {
	gv := o.GroupVersionKind()
	spec, ok := Lookup(gv.Group, gv.Kind)
	if !ok || (spec.Select != nil && !spec.Select(o)) {
		return KindSpec{}, false
	}
	return spec, true
}

func (e *Engine) finding(spec KindSpec, o *unstructured.Unstructured, rule string, sev Severity, msg, fix string) Finding {
	return Finding{
		RuleID:      rule,
		Severity:    sev,
		APIVersion:  o.GetAPIVersion(),
		Kind:        o.GetKind(),
		Namespace:   o.GetNamespace(),
		Name:        o.GetName(),
		Controller:  spec.Controller,
		Message:     msg,
		Remediation: fix,
	}
}

func (e *Engine) checkObject(spec KindSpec, o *unstructured.Unstructured, certs map[string][]certInfo) []Finding {
	var out []Finding

	if spec.Group == GroupCertManager && spec.Kind == "Certificate" {
		k := certificateKey(o)
		if v := EvaluateKey(k, e.opts.Profile); !v.OK {
			out = append(out, e.finding(spec, o, RuleCertificateKey, SeverityError,
				"spec.privateKey: "+v.Reason, Remediation(e.opts.Profile)))
		}
		return out
	}

	shimActive := false
	switch spec.Behaviour {
	case BehaviourShim:
		shimActive = isShimActive(spec, o)
		if shimActive {
			out = append(out, e.checkShimAnnotations(spec, o)...)
		}
	case BehaviourIgnored:
		out = append(out, e.checkIgnoredAnnotations(spec, o)...)
	}

	if spec.TLSRefs != nil {
		out = append(out, e.checkRefs(spec, o, certs, shimActive)...)
	}
	if spec.Checks != nil {
		for _, is := range spec.Checks(o, e.opts.Profile) {
			out = append(out, e.finding(spec, o, is.Rule, is.Severity, is.Message, is.Fix))
		}
	}
	return out
}

// certificateKey reads spec.privateKey of a Certificate and applies
// cert-manager defaults.
func certificateKey(o *unstructured.Unstructured) Key {
	alg, _, _ := unstructured.NestedString(o.Object, "spec", "privateKey", "algorithm")
	var size *int
	if raw, found, _ := unstructured.NestedFieldNoCopy(o.Object, "spec", "privateKey", "size"); found {
		if n, ok := toInt(raw); ok {
			size = &n
		}
	}
	return ResolveKeySpec(alg, size)
}

func toInt(v interface{}) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int32:
		return int(n), true
	case int64:
		return int(n), true
	case float64:
		return int(n), n == float64(int(n))
	}
	return 0, false
}

const annPrefix = "cert-manager.io/"

// isShimActive reports whether cert-manager's ingress-shim or gateway-shim
// will create a Certificate from this resource.
func isShimActive(spec KindSpec, o *unstructured.Unstructured) bool {
	ann := o.GetAnnotations()
	hasIssuer := ann[annPrefix+"issuer"] != "" || ann[annPrefix+"cluster-issuer"] != ""
	if spec.Kind == "Ingress" {
		if ann["kubernetes.io/tls-acme"] == "true" {
			hasIssuer = true
		}
		return hasIssuer && len(ingressRefs(o)) > 0
	}
	return hasIssuer && len(listenerRefs(o)) > 0
}

// checkShimAnnotations evaluates the private-key annotations that
// cert-manager copies onto the Certificates it creates.
func (e *Engine) checkShimAnnotations(spec KindSpec, o *unstructured.Unstructured) []Finding {
	ann := o.GetAnnotations()
	var size *int
	if raw, ok := ann[annPrefix+"private-key-size"]; ok {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return []Finding{e.finding(spec, o, RuleInvalidAnnotation, SeverityWarning,
				fmt.Sprintf("annotation %sprivate-key-size has the non-numeric value %q", annPrefix, raw),
				"use a number such as 384")}
		}
		size = &n
	}
	k := ResolveKeySpec(strings.TrimSpace(ann[annPrefix+"private-key-algorithm"]), size)
	v := EvaluateKey(k, e.opts.Profile)
	if v.OK {
		return nil
	}
	return []Finding{e.finding(spec, o, RuleAnnotationKey, SeverityError,
		"cert-manager will create a Certificate with a weak key: "+v.Reason,
		"set annotations "+annPrefix+"private-key-algorithm and "+annPrefix+"private-key-size; "+Remediation(e.opts.Profile))}
}

// checkIgnoredAnnotations flags cert-manager.io annotations on kinds that
// cert-manager does not document reading them from.
func (e *Engine) checkIgnoredAnnotations(spec KindSpec, o *unstructured.Unstructured) []Finding {
	if hasOwnerKind(o, "Challenge") { // HTTP-01 solver routes created by cert-manager
		return nil
	}
	var keys []string
	for k := range o.GetAnnotations() {
		if strings.HasPrefix(k, annPrefix) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	return []Finding{e.finding(spec, o, RuleAnnotationNoOp, SeverityWarning,
		fmt.Sprintf("cert-manager does not document reading annotations on %s, so %s have no effect here", spec.Kind, strings.Join(keys, ", ")),
		"create a Certificate with the key settings you want and reference its Secret, or put the annotations on an Ingress or Gateway that cert-manager watches")}
}

func hasOwnerKind(o *unstructured.Unstructured, kind string) bool {
	for _, r := range o.GetOwnerReferences() {
		if r.Kind == kind {
			return true
		}
	}
	return false
}

// checkRefs resolves each TLS Secret reference to a Certificate or, when
// secret inspection is enabled, to the Secret itself.
func (e *Engine) checkRefs(spec KindSpec, o *unstructured.Unstructured, certs map[string][]certInfo, shimActive bool) []Finding {
	var out []Finding
	for _, ref := range spec.TLSRefs(o) {
		resolved := false
		key := ref.Namespace + "/" + ref.Name
		matches := certs[key]
		fix := Remediation(e.opts.Profile)
		if ref.Fix != "" {
			fix = ref.Fix
		}

		// Some resources do not state the Secret namespace (Istio, Emissary
		// TLSContext, F5 TLSProfile, Avi HostRule). Fall back to a unique name
		// match in any namespace, and say so.
		note := ""
		if len(matches) == 0 && ref.NamespaceGuess {
			var found []certInfo
			for k, c := range certs {
				if strings.HasSuffix(k, "/"+ref.Name) {
					found = append(found, c...)
				}
			}
			if len(found) == 1 {
				matches = found
				note = " (matched by Secret name only, the resource does not state the namespace of the Secret)"
			}
		}

		for _, c := range matches {
			resolved = true
			if shimActive {
				continue // cert-manager owns this Certificate, PQC001/PQC002 cover it
			}
			if v := EvaluateKey(c.key, e.opts.Profile); !v.OK {
				out = append(out, e.finding(spec, o, RuleReferenceWeakKey, SeverityError,
					fmt.Sprintf("%s Secret %s, issued by Certificate %s/%s: %s%s",
						refIntro(ref), key, c.obj.GetNamespace(), c.obj.GetName(), v.Reason, note),
					fix))
			}
		}

		if e.opts.Secrets != nil {
			sec, err := e.opts.Secrets.GetCertificate(ref.Namespace, ref.Name, ref.Keys)
			switch {
			case err == nil:
				resolved = true
				out = append(out, e.checkSecret(spec, o, ref, sec, fix)...)
			case errors.Is(err, ErrSecretNotFound):
				// handled below as unresolved if nothing else resolved it
			default:
				if !resolved {
					out = append(out, e.finding(spec, o, RuleUnresolvedRef, SeverityInfo,
						fmt.Sprintf("%s Secret %s, which could not be read: %v", refIntro(ref), key, err), ""))
					resolved = true
				}
			}
		}

		// A shim-owned resource gets its Certificate from cert-manager at
		// runtime, so a missing Certificate in the input is expected. A
		// well-known Secret may simply not exist.
		if !resolved && !shimActive && !ref.WellKnown {
			out = append(out, e.finding(spec, o, RuleUnresolvedRef, SeverityInfo,
				fmt.Sprintf("%s references Secret %s, which is not managed by a Certificate in the scanned resources%s",
					ref.Path, key, inspectHint(e.opts.Secrets != nil)),
				"run with --inspect-secrets to read the certificate from the Secret"))
		}
	}
	return out
}

func inspectHint(inspecting bool) string {
	if inspecting {
		return " and does not exist"
	}
	return ""
}

// refIntro starts a message about a reference: "spec.tls.secretName
// references", or for a well-known Secret "Cilium's Hubble server uses".
func refIntro(ref SecretRef) string {
	if ref.WellKnown {
		return ref.Path + " uses"
	}
	return ref.Path + " references"
}

func (e *Engine) checkSecret(spec KindSpec, o *unstructured.Unstructured, ref SecretRef, sec *TLSSecret, fix string) []Finding {
	key := ref.Namespace + "/" + ref.Name
	leaf, err := ParseLeaf(sec.CertPEM)
	if err != nil {
		return []Finding{e.finding(spec, o, RuleUnresolvedRef, SeverityInfo,
			fmt.Sprintf("%s Secret %s, whose certificate could not be parsed: %v", refIntro(ref), key, err), "")}
	}
	var out []Finding
	if v := EvaluateKey(leaf.Key, e.opts.Profile); !v.OK {
		out = append(out, e.finding(spec, o, RuleReferenceWeakKey, SeverityError,
			fmt.Sprintf("%s Secret %s whose certificate (subject %q) has a weak key: %s", refIntro(ref), key, leaf.Subject, v.Reason),
			fix))
	}
	if leaf.WeakSignature {
		out = append(out, e.finding(spec, o, RuleWeakSignature, SeverityError,
			fmt.Sprintf("%s Secret %s whose certificate (subject %q) is signed with %s", refIntro(ref), key, leaf.Subject, leaf.SignatureAlgorithm),
			"reissue the certificate from an issuer that signs with SHA-256 or stronger"))
	}
	return out
}
