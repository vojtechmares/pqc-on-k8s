package check

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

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
