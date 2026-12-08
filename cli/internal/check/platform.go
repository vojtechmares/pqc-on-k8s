package check

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"path"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// GroupPQC and KindIssuerKeys name the object that carries the service
// account issuer's public keys, read from /openid/v1/jwks. The API server
// does not serve it as a resource; the cluster source and the file loader
// create it.
const (
	GroupPQC       = "pqc-on-k8s.dev"
	KindIssuerKeys = "ServiceAccountIssuerKeys"
)

// platformRegistry covers the cluster itself: the control plane, the
// service account issuer, webhook and aggregated API CAs, encryption at
// rest, and the keys that admission policies verify image signatures with.
//
// ClusterConfiguration, KubeletConfiguration and EncryptionConfiguration are
// configuration files, not API resources. They are read with -f; in a
// cluster, kubeadm's copies in the kubeadm-config and kubelet-config
// ConfigMaps are checked instead (see configMapChecks).
func platformRegistry() []KindSpec {
	const k8s = "Kubernetes"
	return []KindSpec{
		{Group: "admissionregistration.k8s.io", Kind: "ValidatingWebhookConfiguration", Controller: k8s, Checks: webhookChecks},
		{Group: "admissionregistration.k8s.io", Kind: "MutatingWebhookConfiguration", Controller: k8s, Checks: webhookChecks},
		{Group: "apiregistration.k8s.io", Kind: "APIService", Controller: k8s, Checks: apiServiceChecks},
		{Group: "apiextensions.k8s.io", Kind: "CustomResourceDefinition", Controller: k8s, Select: hasConversionWebhook, Checks: crdChecks},
		{Group: GroupPQC, Kind: KindIssuerKeys, Controller: k8s, Checks: issuerKeyChecks},

		{Group: "kubeadm.k8s.io", Kind: "ClusterConfiguration", Controller: "kubeadm", Checks: clusterConfigurationChecks},
		{Group: "kubelet.config.k8s.io", Kind: "KubeletConfiguration", Controller: k8s, Checks: kubeletConfigurationChecks},
		{Group: "apiserver.config.k8s.io", Kind: "EncryptionConfiguration", Controller: k8s, Checks: encryptionConfigurationChecks},

		{Group: "policies.kyverno.io", Kind: "ImageValidatingPolicy", Controller: "Kyverno", Checks: imageValidatingPolicyChecks},
		{Group: "policies.kyverno.io", Kind: "NamespacedImageValidatingPolicy", Controller: "Kyverno", Checks: imageValidatingPolicyChecks},
		{Group: "kyverno.io", Kind: "ClusterPolicy", Controller: "Kyverno", Checks: verifyImagesChecks},
		{Group: "kyverno.io", Kind: "Policy", Controller: "Kyverno", Checks: verifyImagesChecks},
		{Group: "policy.sigstore.dev", Kind: "ClusterImagePolicy", Controller: "Sigstore policy-controller", Checks: clusterImagePolicyChecks},
	}
}

// --- Public keys -------------------------------------------------------------

// keyOf describes a parsed public key.
func keyOf(pub crypto.PublicKey) (Key, bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return Key{Algorithm: AlgRSA, Size: k.N.BitLen()}, true
	case *ecdsa.PublicKey:
		return Key{Algorithm: AlgECDSA, Size: k.Curve.Params().BitSize}, true
	case ed25519.PublicKey:
		return Key{Algorithm: AlgEd25519}, true
	}
	return Key{}, false
}

// pemKey is one public key found in PEM data, with what it came from.
type pemKey struct {
	Key  Key
	From string // the certificate subject, or "public key"
	id   string // identifies the key, to report it once
}

// keysFromPEM reads every public key and certificate in PEM data. Private
// keys and unknown blocks are skipped without being parsed.
func keysFromPEM(data []byte) []pemKey {
	var out []pemKey
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return out
		}
		var (
			pub  crypto.PublicKey
			from = "public key"
			err  error
		)
		switch block.Type {
		case "CERTIFICATE":
			var c *x509.Certificate
			if c, err = x509.ParseCertificate(block.Bytes); err == nil {
				pub = c.PublicKey
				from = "certificate " + c.Subject.String()
			}
		case "PUBLIC KEY":
			pub, err = x509.ParsePKIXPublicKey(block.Bytes)
		case "RSA PUBLIC KEY":
			pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
		default:
			continue
		}
		if err != nil {
			continue
		}
		if k, ok := keyOf(pub); ok {
			sum := sha256.Sum256(block.Bytes)
			out = append(out, pemKey{Key: k, From: from, id: string(sum[:])})
		}
	}
}

// pemOrBase64 returns PEM data from a field that holds either PEM text or
// base64 encoded PEM, as caBundle fields do.
func pemOrBase64(v string) []byte {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "-----BEGIN") {
		return []byte(v)
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil
	}
	return b
}

// weakKeyIssues evaluates the keys in PEM data and reports each weak one once.
func weakKeyIssues(data []byte, where string, p Profile, rule, what, fix string, seen map[string]bool) []Issue {
	var out []Issue
	for _, k := range keysFromPEM(data) {
		if seen[k.id] {
			continue
		}
		seen[k.id] = true
		if v := EvaluateKey(k.Key, p); !v.OK {
			out = append(out, Issue{
				Rule:     rule,
				Severity: SeverityError,
				Message:  fmt.Sprintf("%s: %s, %s: %s", where, what, k.From, v.Reason),
				Fix:      fix,
			})
		}
	}
	return out
}

// --- Webhook and aggregated API CAs --------------------------------------------

const caBundleFix = "issue the serving certificate from a CA with an ECDSA P-384 key (or RSA 4096 for the baseline profile). " +
	"With cert-manager, create the CA as a Certificate with privateKey algorithm ECDSA and size 384 and let the cainjector fill caBundle. " +
	"Components that create their own webhook certificates have their own setting"

func caBundleIssues(bundle, where string, p Profile, seen map[string]bool) []Issue {
	if strings.TrimSpace(bundle) == "" {
		return nil
	}
	return weakKeyIssues(pemOrBase64(bundle), where, p, RuleClusterKey,
		"the API server trusts this CA for the TLS connection", caBundleFix, seen)
}

func webhookChecks(o *unstructured.Unstructured, p Profile) []Issue {
	hooks, _, _ := unstructured.NestedSlice(o.Object, "webhooks")
	seen := map[string]bool{}
	var out []Issue
	for i, h := range hooks {
		cb, _, _ := unstructured.NestedString(asMap(h), "clientConfig", "caBundle")
		out = append(out, caBundleIssues(cb, fmt.Sprintf("webhooks[%d].clientConfig.caBundle", i), p, seen)...)
	}
	return out
}

func apiServiceChecks(o *unstructured.Unstructured, p Profile) []Issue {
	cb, _, _ := unstructured.NestedString(o.Object, "spec", "caBundle")
	return caBundleIssues(cb, "spec.caBundle", p, map[string]bool{})
}

func hasConversionWebhook(o *unstructured.Unstructured) bool {
	s, _, _ := unstructured.NestedString(o.Object, "spec", "conversion", "strategy")
	return s == "Webhook"
}

func crdChecks(o *unstructured.Unstructured, p Profile) []Issue {
	cb, _, _ := unstructured.NestedString(o.Object, "spec", "conversion", "webhook", "clientConfig", "caBundle")
	return caBundleIssues(cb, "spec.conversion.webhook.clientConfig.caBundle", p, map[string]bool{})
}

// --- Service account issuer ----------------------------------------------------

// jwkKey describes a JSON Web Key (RFC 7517, RFC 7518).
func jwkKey(m map[string]interface{}) (Key, bool) {
	kty, _ := m["kty"].(string)
	crv, _ := m["crv"].(string)
	switch kty {
	case "RSA":
		n, _ := m["n"].(string)
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(n, "="))
		if err != nil || len(b) == 0 {
			return Key{}, false
		}
		return Key{Algorithm: AlgRSA, Size: new(big.Int).SetBytes(b).BitLen()}, true
	case "EC":
		switch crv {
		case "P-256":
			return Key{Algorithm: AlgECDSA, Size: 256}, true
		case "P-384":
			return Key{Algorithm: AlgECDSA, Size: 384}, true
		case "P-521":
			return Key{Algorithm: AlgECDSA, Size: 521}, true
		}
	case "OKP":
		if crv == "Ed25519" {
			return Key{Algorithm: AlgEd25519}, true
		}
	}
	return Key{}, false
}

func issuerKeyChecks(o *unstructured.Unstructured, p Profile) []Issue {
	keys, _, _ := unstructured.NestedSlice(o.Object, "keys")
	var out []Issue
	for i, raw := range keys {
		m := asMap(raw)
		k, ok := jwkKey(m)
		if !ok {
			continue
		}
		v := EvaluateKey(k, p)
		if v.OK {
			continue
		}
		kid, _ := m["kid"].(string)
		out = append(out, Issue{
			Rule:     RuleClusterKey,
			Severity: SeverityError,
			Message:  fmt.Sprintf("keys[%d] (kid %s): the service account issuer publishes this key to verify service account tokens: %s", i, kid, v.Reason),
			Fix: "replace the API server's --service-account-signing-key-file with an ECDSA P-384 key. --service-account-key-file accepts several keys, " +
				"so the old public key can keep verifying existing tokens during the switch. kubeadm creates this key with its encryptionAlgorithm " +
				"and keeps an existing one. On a managed cluster the provider owns the key",
		})
	}
	return out
}

// --- kubeadm and kubelet configuration ---------------------------------------

// kubeadmKeys maps kubeadm's encryptionAlgorithm values to keys. Kubernetes
// 1.37 accepts these, with RSA-2048 as the default.
var kubeadmKeys = map[string]Key{
	"RSA-2048":   {Algorithm: AlgRSA, Size: 2048},
	"RSA-3072":   {Algorithm: AlgRSA, Size: 3072},
	"RSA-4096":   {Algorithm: AlgRSA, Size: 4096},
	"ECDSA-P256": {Algorithm: AlgECDSA, Size: 256},
	"ECDSA-P384": {Algorithm: AlgECDSA, Size: 384},
}

func kubeadmKeyIssues(cfg map[string]interface{}, where string, p Profile) []Issue {
	alg, _ := cfg["encryptionAlgorithm"].(string)
	set := "encryptionAlgorithm is " + alg
	if alg == "" {
		alg = "RSA-2048"
		set = "encryptionAlgorithm is not set, so kubeadm uses RSA-2048"
	}
	k, ok := kubeadmKeys[alg]
	if !ok {
		return nil // kubeadm rejects it, or a newer kubeadm knows it
	}
	v := EvaluateKey(k, p)
	if v.OK {
		return nil
	}
	fix := "set encryptionAlgorithm to ECDSA-P384 (kubeadm 1.34 and later) or RSA-4096"
	if p == ProfileStrict {
		fix = "set encryptionAlgorithm to ECDSA-P384 (kubeadm 1.34 and later)"
	}
	return []Issue{{
		Rule:     RuleClusterKey,
		Severity: SeverityError,
		Message: fmt.Sprintf("%s%s: %s. kubeadm creates the cluster CAs, the API server, kubelet client, etcd and front proxy certificates, "+
			"and the service account signing key with it", where, set, v.Reason),
		Fix: fix + ". It applies to keys kubeadm creates after the change, so existing CAs, certificates and the service account key need a planned rotation",
	}}
}

func clusterConfigurationChecks(o *unstructured.Unstructured, p Profile) []Issue {
	return kubeadmKeyIssues(o.Object, "", p)
}

// Go's crypto/tls CurveID values of the hybrid groups: SecP256r1MLKEM768,
// X25519MLKEM768 and SecP384r1MLKEM1024.
var hybridCurveIDs = []string{"4587", "4588", "4589"}

func hasHybridCurveID(ids []string) bool {
	for _, id := range ids {
		if slices.Contains(hybridCurveIDs, strings.TrimSpace(id)) {
			return true
		}
	}
	return false
}

const curveIDFix = "add 4588 (X25519MLKEM768) to the list, or remove the list to use Go's defaults, which include it from Go 1.24 (Kubernetes 1.33)"

func kubeletCurveIssues(cfg map[string]interface{}, where string) []Issue {
	raw, ok := cfg["tlsCurvePreferences"].([]interface{})
	if !ok || len(raw) == 0 {
		return nil
	}
	ids := make([]string, 0, len(raw))
	for _, v := range raw {
		ids = append(ids, fmt.Sprint(v))
	}
	if hasHybridCurveID(ids) {
		return nil
	}
	return []Issue{{
		Rule:     RuleHybridRuledOut,
		Severity: SeverityWarning,
		Message:  fmt.Sprintf("%stlsCurvePreferences is %s, with no hybrid post-quantum group, so the kubelet's TLS server never negotiates one", where, strings.Join(ids, ", ")),
		Fix:      curveIDFix,
	}}
}

func kubeletConfigurationChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	return kubeletCurveIssues(o.Object, "")
}

// kubeadm keeps its configuration in kube-system.
const (
	kubeadmConfigMap = "kubeadm-config"
	kubeletConfigMap = "kubelet-config"
)

func isKubeadmConfigMap(o *unstructured.Unstructured) bool {
	n := o.GetName()
	return (n == kubeadmConfigMap || n == kubeletConfigMap) && o.GetNamespace() == "kube-system"
}

func kubeadmConfigMapChecks(o *unstructured.Unstructured, p Profile) []Issue {
	key := "ClusterConfiguration"
	if o.GetName() == kubeletConfigMap {
		key = "kubelet"
	}
	raw, _, _ := unstructured.NestedString(o.Object, "data", key)
	var cfg map[string]interface{}
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil || cfg == nil {
		return nil
	}
	where := "data." + key + ": "
	if key == "kubelet" {
		return kubeletCurveIssues(cfg, where)
	}
	return kubeadmKeyIssues(cfg, where, p)
}

// --- Control plane containers ------------------------------------------------

func stringsOf(v interface{}) []string {
	raw, _ := v.([]interface{})
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if str, ok := s.(string); ok {
			out = append(out, str)
		}
	}
	return out
}

// flagValue finds --name=value or --name value in a command line.
func flagValue(args []string, name string) (string, bool) {
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, "--"+name+"="); ok {
			return v, true
		}
		if a == "--"+name && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

// curveFlagIssues checks the value of a --tls-curve-preferences flag, given
// on a command line or in an installer's configuration.
func curveFlagIssues(where, value string) []Issue {
	if strings.TrimSpace(value) == "" || hasHybridCurveID(strings.Split(value, ",")) {
		return nil
	}
	return []Issue{{
		Rule:     RuleHybridRuledOut,
		Severity: SeverityWarning,
		Message:  fmt.Sprintf("%s=%s names no hybrid post-quantum group, so this server never negotiates one", where, value),
		Fix:      curveIDFix,
	}}
}

// controlPlaneIssues checks the command lines of Kubernetes components:
// --tls-curve-preferences on any of them (kube-apiserver, the controller
// manager and the scheduler share it from Kubernetes 1.36), and whether the
// API server encrypts Secrets at rest.
func controlPlaneIssues(spec map[string]interface{}, specPath string) []Issue {
	containers, _ := spec["containers"].([]interface{})
	var out []Issue
	for i, c := range containers {
		cm := asMap(c)
		command := stringsOf(cm["command"])
		args := append(append([]string{}, command...), stringsOf(cm["args"])...)
		name, _ := cm["name"].(string)
		where := fmt.Sprintf("%s.containers[%d] (%s)", specPath, i, name)
		if v, ok := flagValue(args, "tls-curve-preferences"); ok {
			out = append(out, curveFlagIssues(where+": --tls-curve-preferences", v)...)
		}
		if len(command) > 0 && path.Base(command[0]) == "kube-apiserver" {
			if _, ok := flagValue(args, "encryption-provider-config"); !ok {
				out = append(out, Issue{
					Rule:     RuleAtRest,
					Severity: SeverityWarning,
					Message: where + ": kube-apiserver runs without --encryption-provider-config, so it stores Secrets in etcd unencrypted, " +
						"including the private keys of TLS Secrets. Anyone who reads etcd or a backup of it gets them",
					Fix: "write an EncryptionConfiguration whose first provider for secrets is not identity, and pass it with --encryption-provider-config. " +
						"The kms provider (KMS v2) keeps the key outside the cluster",
				})
			}
		}
	}
	return out
}

// --- Encryption at rest ------------------------------------------------------

// coversSecrets reports whether an EncryptionConfiguration entry applies to
// Secrets: by name, or through the core group or global wildcard.
func coversSecrets(resources []string) bool {
	for _, r := range resources {
		if r == "secrets" || r == "*." || r == "*.*" {
			return true
		}
	}
	return false
}

func encryptionConfigurationChecks(o *unstructured.Unstructured, p Profile) []Issue {
	entries, _, _ := unstructured.NestedSlice(o.Object, "resources")
	for i, e := range entries {
		em := asMap(e)
		if !coversSecrets(stringsOf(em["resources"])) {
			continue
		}
		// The first entry that covers Secrets decides, and its first
		// provider encrypts what is written.
		providers, _ := em["providers"].([]interface{})
		if len(providers) == 0 {
			return nil
		}
		where := fmt.Sprintf("resources[%d].providers[0]", i)
		first := asMap(providers[0])
		if _, ok := first["identity"]; ok {
			return []Issue{{
				Rule:     RuleAtRest,
				Severity: SeverityWarning,
				Message:  where + " is identity, so Secrets are written to etcd unencrypted, including the private keys of TLS Secrets",
				Fix:      "put an encrypting provider first, such as kms (KMS v2), and keep identity after it only while existing data is rewritten",
			}}
		}
		if p != ProfileStrict {
			return nil
		}
		for _, name := range []string{"aesgcm", "aescbc"} {
			keys, _, _ := unstructured.NestedSlice(first, name, "keys")
			if len(keys) == 0 {
				continue
			}
			secret, _ := asMap(keys[0])["secret"].(string)
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secret))
			if err != nil || len(b) >= 32 {
				return nil
			}
			return []Issue{{
				Rule:     RuleAtRest,
				Severity: SeverityWarning,
				Message:  fmt.Sprintf("%s is %s with a %d byte key (AES-%d); the strict profile asks for 32 byte keys (AES-256), as CNSA 2.0 does", where, name, len(b), len(b)*8),
				Fix:      "add a new first key of 32 random bytes and rewrite the Secrets, or move to the kms provider",
			}}
		}
		return nil
	}
	return []Issue{{
		Rule:     RuleAtRest,
		Severity: SeverityWarning,
		Message:  "no entry covers secrets, so Secrets are written to etcd unencrypted, including the private keys of TLS Secrets",
		Fix:      "add an entry for secrets whose first provider encrypts, such as kms (KMS v2)",
	}}
}

// --- Image signature verification ---------------------------------------------

func signingKeyFix(p Profile) string {
	if p == ProfileStrict {
		return "sign with an ECDSA P-384 key and verify with its public key. cosign generate-key-pair creates ECDSA P-256 keys"
	}
	return "sign with an ECDSA key (P-256 or P-384) or RSA 4096, and verify with its public key. cosign generate-key-pair creates ECDSA P-256 keys"
}

func signingKeyIssues(data, where string, p Profile, seen map[string]bool) []Issue {
	if strings.TrimSpace(data) == "" {
		return nil
	}
	return weakKeyIssues([]byte(data), where, p, RuleSigningKey,
		"images signed with this key are admitted", signingKeyFix(p), seen)
}

func imageValidatingPolicyChecks(o *unstructured.Unstructured, p Profile) []Issue {
	attestors, _, _ := unstructured.NestedSlice(o.Object, "spec", "attestors")
	seen := map[string]bool{}
	var out []Issue
	for i, a := range attestors {
		am := asMap(a)
		key, _, _ := unstructured.NestedString(am, "cosign", "key", "data")
		out = append(out, signingKeyIssues(key, fmt.Sprintf("spec.attestors[%d].cosign.key.data", i), p, seen)...)
		certs, _, _ := unstructured.NestedString(am, "notary", "certs", "value")
		out = append(out, signingKeyIssues(certs, fmt.Sprintf("spec.attestors[%d].notary.certs.value", i), p, seen)...)
	}
	return out
}

func verifyImagesChecks(o *unstructured.Unstructured, p Profile) []Issue {
	rules, _, _ := unstructured.NestedSlice(o.Object, "spec", "rules")
	seen := map[string]bool{}
	var out []Issue
	for r, rule := range rules {
		vis, _, _ := unstructured.NestedSlice(asMap(rule), "verifyImages")
		for v, vi := range vis {
			attestors, _, _ := unstructured.NestedSlice(asMap(vi), "attestors")
			for a, at := range attestors {
				entries, _, _ := unstructured.NestedSlice(asMap(at), "entries")
				for e, en := range entries {
					base := fmt.Sprintf("spec.rules[%d].verifyImages[%d].attestors[%d].entries[%d]", r, v, a, e)
					keys, _, _ := unstructured.NestedString(asMap(en), "keys", "publicKeys")
					out = append(out, signingKeyIssues(keys, base+".keys.publicKeys", p, seen)...)
					cert, _, _ := unstructured.NestedString(asMap(en), "certificates", "cert")
					out = append(out, signingKeyIssues(cert, base+".certificates.cert", p, seen)...)
				}
			}
		}
	}
	return out
}

func clusterImagePolicyChecks(o *unstructured.Unstructured, p Profile) []Issue {
	authorities, _, _ := unstructured.NestedSlice(o.Object, "spec", "authorities")
	seen := map[string]bool{}
	var out []Issue
	for i, a := range authorities {
		key, _, _ := unstructured.NestedString(asMap(a), "key", "data")
		out = append(out, signingKeyIssues(key, fmt.Sprintf("spec.authorities[%d].key.data", i), p, seen)...)
	}
	return out
}
