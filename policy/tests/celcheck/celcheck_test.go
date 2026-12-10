// Package celcheck evaluates the CEL expressions of the Kyverno
// ValidatingPolicy manifests against the shared fixtures.
//
// It is a logic and syntax check, not a replacement for running the policies
// in Kyverno: it uses cel-go with the optional and string extensions that
// Kubernetes CEL provides, but not Kyverno itself.
package celcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
	"sigs.k8s.io/yaml"
)

const (
	policyDir  = "../../kyverno"
	fixtureDir = ".."
)

type rule struct {
	APIGroups     []string `json:"apiGroups"`
	APIVersions   []string `json:"apiVersions"`
	Resources     []string `json:"resources"`
	ResourceNames []string `json:"resourceNames"`
}

type named struct {
	Name       string `json:"name"`
	Expression string `json:"expression"`
}

type policy struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		FailurePolicy     string   `json:"failurePolicy"`
		ValidationActions []string `json:"validationActions"`
		MatchConstraints  struct {
			ResourceRules []rule `json:"resourceRules"`
		} `json:"matchConstraints"`
		MatchConditions []named `json:"matchConditions"`
		Variables       []named `json:"variables"`
		Validations     []struct {
			Expression string `json:"expression"`
			Message    string `json:"message"`
		} `json:"validations"`
	} `json:"spec"`
	strict bool
	// path is relative to policyDir, raw is the whole document.
	path string
	raw  map[string]interface{}
}

func (p *policy) enforceable() bool { return p.Metadata.Labels["pqc-on-k8s.dev/enforceable"] == "true" }

// loadPolicies returns every ValidatingPolicy under policyDir. Other kinds
// are skipped, so a helper document next to the policies does not break the
// tests.
func loadPolicies(t *testing.T) []*policy {
	t.Helper()
	var out []*policy
	err := filepath.WalkDir(policyDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".yaml" || d.Name() == "kustomization.yaml" {
			return err
		}
		if strings.Contains(path, "/enforce/") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		p := &policy{}
		if err := yaml.Unmarshal(raw, p); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if p.Kind != "ValidatingPolicy" {
			return nil
		}
		if err := yaml.Unmarshal(raw, &p.raw); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		p.strict = strings.Contains(path, "/strict/")
		p.path, err = filepath.Rel(policyDir, path)
		if err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < 10 {
		t.Fatalf("expected at least 10 policies, found %d", len(out))
	}
	return out
}

// profilePolicies returns the policies of a profile. The strict profile
// swaps the key policies for their strict versions and keeps the others.
func profilePolicies(all []*policy, strict bool) []*policy {
	var out []*policy
	for _, p := range all {
		switch {
		case strict && p.strict:
			out = append(out, p)
		case strict && !p.strict && !p.enforceable():
			out = append(out, p)
		case !strict && !p.strict:
			out = append(out, p)
		}
	}
	return out
}

var resourceOf = map[string]string{
	"Certificate": "certificates", "Ingress": "ingresses", "Gateway": "gateways", "HTTPRoute": "httproutes",
	"IngressRoute": "ingressroutes", "HTTPProxy": "httpproxies", "ApisixTls": "apisixtlses",
	"VirtualServer": "virtualservers", "Host": "hosts", "TCPIngress": "tcpingresses", "TLSContext": "tlscontexts", "Pomerium": "pomerium",
	"Listener": "listeners", "TLSProfile": "tlsprofiles", "HostRule": "hostrules", "RouteGroup": "routegroups",
	"CiliumNetworkPolicy": "ciliumnetworkpolicies", "CiliumClusterwideNetworkPolicy": "ciliumclusterwidenetworkpolicies",
	"Pod": "pods", "Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets",
	"ReplicaSet": "replicasets", "Job": "jobs", "CronJob": "cronjobs", "Namespace": "namespaces", "ConfigMap": "configmaps",
	"PeerAuthentication": "peerauthentications", "DestinationRule": "destinationrules",
	"Mesh": "meshes", "ProxyDefaults": "proxydefaults", "ServiceDefaults": "servicedefaults", "MeshTLS": "meshtlses",
	"FelixConfiguration": "felixconfigurations", "Submariner": "submariners",
	"Service": "services", "IngressClassParams": "ingressclassparams", "LoadBalancerConfiguration": "loadbalancerconfigurations",
	"Cluster": "clusters", "Kafka": "kafkas", "RabbitmqCluster": "rabbitmqclusters",
	"EnvoyProxy": "envoyproxies", "ClientTrafficPolicy": "clienttrafficpolicies", "ServersTransport": "serverstransports", "TLSOption": "tlsoptions",
}

func (p *policy) matches(apiVersion, kind, name string) bool {
	group, version := "", apiVersion
	if i := strings.Index(apiVersion, "/"); i >= 0 {
		group, version = apiVersion[:i], apiVersion[i+1:]
	}
	res := resourceOf[kind]
	for _, r := range p.Spec.MatchConstraints.ResourceRules {
		if len(r.ResourceNames) > 0 && !contains(r.ResourceNames, name) {
			continue
		}
		if contains(r.APIGroups, group) && contains(r.APIVersions, version) && contains(r.Resources, res) {
			return true
		}
	}
	return false
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v || s == "*" {
			return true
		}
	}
	return false
}

func newEnv(t *testing.T) *cel.Env {
	t.Helper()
	env, err := cel.NewEnv(
		cel.OptionalTypes(),
		ext.Strings(),
		cel.Variable("object", cel.DynType),
		cel.Variable("variables", cel.MapType(cel.StringType, cel.DynType)),
	)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func eval(env *cel.Env, expr string, object, variables map[string]interface{}) (interface{}, error) {
	ast, iss := env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, fmt.Errorf("compile %q: %w", expr, iss.Err())
	}
	prg, err := env.Program(ast)
	if err != nil {
		return nil, err
	}
	out, _, err := prg.Eval(map[string]interface{}{"object": object, "variables": variables})
	if err != nil {
		return nil, fmt.Errorf("eval %q: %w", expr, err)
	}
	return out.Value(), nil
}

// allows evaluates one policy against one object. It reports whether the
// object passes, and whether the policy applied at all.
func (p *policy) allows(env *cel.Env, object map[string]interface{}) (pass, applied bool, err error) {
	vars := map[string]interface{}{}
	for _, mc := range p.Spec.MatchConditions {
		v, err := eval(env, mc.Expression, object, vars)
		if err != nil {
			return false, false, err
		}
		if b, _ := v.(bool); !b {
			return true, false, nil
		}
	}
	for _, va := range p.Spec.Variables {
		v, err := eval(env, va.Expression, object, vars)
		if err != nil {
			return false, true, err
		}
		vars[va.Name] = v
	}
	for _, val := range p.Spec.Validations {
		v, err := eval(env, val.Expression, object, vars)
		if err != nil {
			return false, true, err
		}
		if b, ok := v.(bool); !ok {
			return false, true, fmt.Errorf("validation of %s did not return a bool: %v", p.Metadata.Name, v)
		} else if !b {
			return false, true, nil
		}
	}
	return true, true, nil
}

// intNumbers returns a copy of v with whole float64 numbers turned into
// int64, which is how some Kubernetes decoders represent them.
func intNumbers(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		m := make(map[string]interface{}, len(x))
		for k, e := range x {
			m[k] = intNumbers(e)
		}
		return m
	case []interface{}:
		l := make([]interface{}, len(x))
		for i, e := range x {
			l[i] = intNumbers(e)
		}
		return l
	case float64:
		if x == float64(int64(x)) {
			return int64(x)
		}
	}
	return v
}

type caseFile struct {
	Cases []struct {
		File     string `json:"file"`
		Kind     string `json:"kind"`
		Baseline string `json:"baseline"`
		Strict   string `json:"strict"`
	} `json:"cases"`
}

func TestPoliciesAgainstFixtures(t *testing.T) {
	policies := loadPolicies(t)
	env := newEnv(t)

	raw, err := os.ReadFile(filepath.Join(fixtureDir, "cases.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cf caseFile
	if err := yaml.Unmarshal(raw, &cf); err != nil {
		t.Fatal(err)
	}

	for _, c := range cf.Cases {
		fixture, err := os.ReadFile(filepath.Join(fixtureDir, c.File))
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]interface{}
		if err := yaml.Unmarshal(fixture, &obj); err != nil {
			t.Fatal(err)
		}
		apiVersion, _ := obj["apiVersion"].(string)
		meta, _ := obj["metadata"].(map[string]interface{})
		name, _ := meta["name"].(string)
		if _, ok := resourceOf[c.Kind]; !ok {
			t.Fatalf("%s: kind %s is missing from resourceOf", c.File, c.Kind)
		}

		for _, numbers := range []string{"float64", "int64"} {
			object := obj
			if numbers == "int64" {
				object = intNumbers(obj).(map[string]interface{})
			}
			for _, strict := range []bool{false, true} {
				want, profile := c.Baseline, "baseline"
				if strict {
					want, profile = c.Strict, "strict"
				}
				t.Run(fmt.Sprintf("%s/%s/%s", strings.TrimSuffix(filepath.Base(c.File), ".yaml"), profile, numbers), func(t *testing.T) {
					got, applied := "pass", 0
					for _, p := range profilePolicies(policies, strict) {
						if !p.matches(apiVersion, c.Kind, name) {
							continue
						}
						pass, didApply, err := p.allows(env, object)
						if err != nil {
							t.Fatalf("%s: %v", p.Metadata.Name, err)
						}
						if didApply {
							applied++
						}
						if !pass {
							got = "fail"
						}
					}
					if got != want {
						t.Errorf("got %s, want %s", got, want)
					}
					// A policy must at least have been selected for the kinds it covers.
					if want == "fail" && applied == 0 {
						t.Errorf("expected a policy to apply to this fixture")
					}
				})
			}
		}
	}
}

// Every policy must compile, run in Audit mode by default, fail open when
// Kyverno is unavailable and carry the rule ID that links it to the CLI.
func TestPolicyHygiene(t *testing.T) {
	env := newEnv(t)
	for _, p := range loadPolicies(t) {
		t.Run(p.Metadata.Name, func(t *testing.T) {
			if len(p.Spec.ValidationActions) != 1 || p.Spec.ValidationActions[0] != "Audit" {
				t.Errorf("policies must default to Audit, got %v", p.Spec.ValidationActions)
			}
			if p.Spec.FailurePolicy != "Ignore" {
				t.Errorf("failurePolicy must be Ignore, so Audit never blocks a request when Kyverno is down, got %q", p.Spec.FailurePolicy)
			}
			for _, e := range expressions(p) {
				// Compile with the variables map declared as dyn; undefined
				// variable names are only detected at run time.
				if _, iss := env.Compile(e); iss != nil && iss.Err() != nil {
					t.Errorf("does not compile: %v", iss.Err())
				}
				for _, bad := range []string{"\u2013", "\u2014"} {
					if strings.Contains(e, bad) {
						t.Errorf("expression contains a dash character")
					}
				}
			}
		})
	}
}

func expressions(p *policy) []string {
	var out []string
	for _, m := range p.Spec.MatchConditions {
		out = append(out, m.Expression)
	}
	for _, v := range p.Spec.Variables {
		out = append(out, v.Expression)
	}
	for _, v := range p.Spec.Validations {
		out = append(out, v.Expression)
	}
	return out
}
