package celcheck

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// viewResources are the (group, resource) pairs that Kyverno's reports
// controller can read through the built-in view ClusterRole, which the Helm
// chart binds. Policies on other resources need a grant in kyverno-rbac.yaml.
var viewResources = map[groupResource]bool{
	{"", "pods"}: true, {"", "configmaps"}: true, {"", "namespaces"}: true, {"", "services"}: true,
	{"apps", "deployments"}: true, {"apps", "statefulsets"}: true, {"apps", "daemonsets"}: true, {"apps", "replicasets"}: true,
	{"batch", "jobs"}: true, {"batch", "cronjobs"}: true,
	{"networking.k8s.io", "ingresses"}: true,
}

const (
	rbacFile       = "kyverno-rbac.yaml"
	rbacLabel      = "rbac.kyverno.io/aggregate-to-reports-controller"
	rbacRolePrefix = "pqc-on-k8s-kyverno-reports-"
)

type groupResource struct{ group, resource string }

type clusterRole struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Rules []struct {
		APIGroups []string `json:"apiGroups"`
		Resources []string `json:"resources"`
		Verbs     []string `json:"verbs"`
	} `json:"rules"`
}

type kustomization struct {
	Resources []string `json:"resources"`
}

// TestReportsControllerCanReadPolicyResources checks that every resource a
// policy matches outside the view ClusterRole has a get, list and watch grant
// in the kyverno-rbac.yaml of the policy's directory. Without it Kyverno
// cannot report on the resource, and Audit mode writes no PolicyReport.
func TestReportsControllerCanReadPolicyResources(t *testing.T) {
	needed := map[string]map[groupResource]bool{}
	for _, p := range loadPolicies(t) {
		dir := topDirectory(p)
		for _, r := range p.Spec.MatchConstraints.ResourceRules {
			for _, g := range r.APIGroups {
				for _, res := range r.Resources {
					key := groupResource{g, res}
					if viewResources[key] {
						continue
					}
					if needed[dir] == nil {
						needed[dir] = map[groupResource]bool{}
					}
					needed[dir][key] = true
				}
			}
		}
	}
	if len(needed) == 0 {
		t.Fatal("no policy matches a resource outside the view ClusterRole, the test is out of date")
	}

	for dir, want := range needed {
		t.Run(dir, func(t *testing.T) {
			checkKustomizationLists(t, filepath.Join(policyDir, dir, "kustomization.yaml"), rbacFile)
			granted := readGrants(t, filepath.Join(policyDir, dir, rbacFile), rbacRolePrefix+dir)
			for key := range want {
				if !granted[key] {
					t.Errorf("%s/%s is matched by a policy but not granted get, list and watch in %s", key.group, key.resource, rbacFile)
				}
			}
			for key := range granted {
				if !want[key] {
					t.Errorf("%s/%s is granted in %s but no policy in %s matches it outside view", key.group, key.resource, rbacFile, dir)
				}
			}
		})
	}
}

// readGrants returns the (group, resource) pairs that the ClusterRole in file
// grants get, list and watch on, and nothing else.
func readGrants(t *testing.T, file, name string) map[groupResource]bool {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%s is needed because the policies match resources outside view: %v", file, err)
	}
	var cr clusterRole
	if err := yaml.Unmarshal(raw, &cr); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	if cr.Kind != "ClusterRole" {
		t.Fatalf("%s: kind is %q, want ClusterRole", file, cr.Kind)
	}
	if cr.Metadata.Name != name {
		t.Errorf("%s: ClusterRole is named %q, want %q", file, cr.Metadata.Name, name)
	}
	if cr.Metadata.Labels[rbacLabel] != "true" {
		t.Errorf("%s: ClusterRole must carry the label %s: \"true\"", file, rbacLabel)
	}
	granted := map[groupResource]bool{}
	for _, rule := range cr.Rules {
		verbs := append([]string(nil), rule.Verbs...)
		sort.Strings(verbs)
		if !reflect.DeepEqual(verbs, []string{"get", "list", "watch"}) {
			t.Errorf("%s: verbs %v, want exactly get, list and watch", file, rule.Verbs)
		}
		for _, g := range rule.APIGroups {
			for _, res := range rule.Resources {
				granted[groupResource{g, res}] = true
			}
		}
	}
	return granted
}

// checkKustomizationLists checks that the kustomization file lists the given
// resource, so that applying the directory applies it too.
func checkKustomizationLists(t *testing.T, file, resource string) {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var k kustomization
	if err := yaml.Unmarshal(raw, &k); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	for _, r := range k.Resources {
		if r == resource {
			return
		}
	}
	t.Errorf("%s does not list %s in resources", file, resource)
}

// topDirectory returns the directory under policy/kyverno that a policy
// belongs to. The strict variants in meshes/strict and platform/strict belong
// to their parent directory, so only the first path element counts.
func topDirectory(p *policy) string {
	return strings.Split(filepath.ToSlash(p.path), "/")[0]
}
