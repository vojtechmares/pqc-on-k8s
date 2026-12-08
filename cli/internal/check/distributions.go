package check

import (
	"encoding/json"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// distributionRegistry covers the configuration of Kubernetes distributions
// other than kubeadm: k0s's ClusterConfig, which a cluster with dynamic
// configuration serves. K3s and RKE2 keep their configuration in a file
// without a kind, which is not read.
func distributionRegistry() []KindSpec {
	return []KindSpec{
		{Group: "k0s.k0sproject.io", Kind: "ClusterConfig", Controller: "k0s", Checks: k0sClusterConfigChecks},
	}
}

// argValue reads a flag from an installer's map of extra arguments, whose
// values are strings or lists of strings.
func argValue(args map[string]interface{}, name string) (string, bool) {
	v, ok := args[name]
	if !ok || v == nil {
		return "", false
	}
	if list, isList := v.([]interface{}); isList {
		return strings.Join(stringsOf(list), ","), true
	}
	return fmt.Sprint(v), true
}

// --- The cluster CA, for any distribution ----------------------------------

// The kube-root-ca.crt ConfigMap holds the CA bundle that pods use to verify
// the API server. Kubernetes publishes it in every namespace; the one in
// kube-system is read.
const rootCAConfigMap = "kube-root-ca.crt"

func isRootCAConfigMap(o *unstructured.Unstructured) bool {
	return o.GetName() == rootCAConfigMap && o.GetNamespace() == "kube-system"
}

const clusterCAFix = "the installer creates the cluster CA: set kubeadm's encryptionAlgorithm, or give K3s, RKE2, Talos or k0s your own CA " +
	"before the cluster is created, see the control plane guide. Replacing the CA of a running cluster is a planned rotation. On a managed cluster the provider owns this CA"

func rootCAChecks(o *unstructured.Unstructured, p Profile) []Issue {
	bundle, _, _ := unstructured.NestedString(o.Object, "data", "ca.crt")
	return weakKeyIssues([]byte(bundle), "data.ca.crt", p, RuleClusterKey,
		"pods use this CA to verify the API server", clusterCAFix, map[string]bool{})
}

// --- k0s ---------------------------------------------------------------------

// k0s keeps each worker profile, with its KubeletConfiguration as JSON, in a
// ConfigMap worker-config-<profile>-<version> in kube-system.
const k0sWorkerProfileLabel = "k0s.k0sproject.io/worker-profile"

func isK0sWorkerConfig(o *unstructured.Unstructured) bool {
	_, labelled := o.GetLabels()[k0sWorkerProfileLabel]
	return labelled && o.GetNamespace() == "kube-system" && strings.HasPrefix(o.GetName(), "worker-config-")
}

func k0sWorkerConfigChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	raw, _, _ := unstructured.NestedString(o.Object, "data", "kubeletConfiguration")
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil || cfg == nil {
		return nil
	}
	return kubeletCurveIssues(cfg, "data.kubeletConfiguration: ")
}

func k0sComponentArgs(o *unstructured.Unstructured, field string) (map[string]interface{}, []string, bool) {
	comp, found, _ := unstructured.NestedMap(o.Object, "spec", field)
	if !found {
		return nil, nil, false
	}
	extra, _ := comp["extraArgs"].(map[string]interface{})
	return extra, stringsOf(comp["rawArgs"]), true
}

// k0sClusterConfigChecks reads the ClusterConfig, from the file k0s starts
// with or from the cluster. k0s strips spec.api from the copy it keeps in
// the cluster, so encryption at rest is judged only when spec.api is there.
func k0sClusterConfigChecks(o *unstructured.Unstructured, _ Profile) []Issue {
	var out []Issue
	for _, field := range []string{"api", "controllerManager", "scheduler"} {
		extra, raw, found := k0sComponentArgs(o, field)
		if !found {
			continue
		}
		if v, ok := argValue(extra, "tls-curve-preferences"); ok {
			out = append(out, curveFlagIssues("spec."+field+".extraArgs tls-curve-preferences", v)...)
		} else if v, ok := flagValue(raw, "tls-curve-preferences"); ok {
			out = append(out, curveFlagIssues("spec."+field+".rawArgs --tls-curve-preferences", v)...)
		}
	}
	if extra, raw, found := k0sComponentArgs(o, "api"); found {
		_, inExtra := argValue(extra, "encryption-provider-config")
		_, inRaw := flagValue(raw, "encryption-provider-config")
		if !inExtra && !inRaw {
			out = append(out, Issue{
				Rule:     RuleAtRest,
				Severity: SeverityWarning,
				Message: "spec.api.extraArgs sets no encryption-provider-config, and k0s has no setting of its own for encryption at rest, " +
					"so the API server stores Secrets in etcd unencrypted, including the private keys of TLS Secrets",
				Fix: "write an EncryptionConfiguration to the same path on every controller, and set spec.api.extraArgs encryption-provider-config to that path",
			})
		}
	}
	profiles, _, _ := unstructured.NestedSlice(o.Object, "spec", "workerProfiles")
	for i, wp := range profiles {
		m := asMap(wp)
		values, _ := m["values"].(map[string]interface{})
		name, _ := m["name"].(string)
		out = append(out, kubeletCurveIssues(values, fmt.Sprintf("spec.workerProfiles[%d] (%s).values: ", i, name))...)
	}
	return out
}
