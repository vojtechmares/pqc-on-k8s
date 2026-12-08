package celcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// The kyverno-test.yaml files are meant for `kyverno test`, which is not run
// here. This test cannot prove they pass in Kyverno, but it catches the
// mistakes that make them fail for boring reasons: a policy path that went
// stale when the files were moved, a resource name that matches no fixture,
// or an expected result that disagrees with cases.yaml.

type kyvernoTest struct {
	Policies  []string `json:"policies"`
	Resources []string `json:"resources"`
	Results   []struct {
		Policy             string   `json:"policy"`
		IsValidatingPolicy bool     `json:"isValidatingPolicy"`
		Kind               string   `json:"kind"`
		Resources          []string `json:"resources"`
		Result             string   `json:"result"`
	} `json:"results"`
}

type meta struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
}

func readMeta(t *testing.T, path string) meta {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m meta
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

func TestKyvernoTestFilesAreConsistent(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(fixtureDir, "*", "kyverno-test.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no kyverno-test.yaml files found (err=%v)", err)
	}

	raw, err := os.ReadFile(filepath.Join(fixtureDir, "cases.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cf caseFile
	if err := yaml.Unmarshal(raw, &cf); err != nil {
		t.Fatal(err)
	}
	type expectation struct{ kind, baseline, strict string }
	byName := map[string]expectation{} // fixture metadata.name -> expected outcome
	for _, c := range cf.Cases {
		byName[readMeta(t, filepath.Join(fixtureDir, c.File)).Metadata.Name] = expectation{c.Kind, c.Baseline, c.Strict}
	}

	for _, file := range files {
		file := file
		t.Run(filepath.Base(filepath.Dir(file)), func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var kt kyvernoTest
			if err := yaml.Unmarshal(raw, &kt); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Dir(file)

			policyNames := map[string]bool{}
			strict := false
			for _, p := range kt.Policies {
				full := filepath.Join(dir, p)
				if _, err := os.Stat(full); err != nil {
					t.Errorf("policy path %q does not exist: %v", p, err)
					continue
				}
				policyNames[readMeta(t, full).Metadata.Name] = true
				strict = strict || strings.Contains(filepath.ToSlash(p), "/strict/")
			}

			listed := map[string]bool{}
			for _, r := range kt.Resources {
				full := filepath.Join(dir, r)
				if _, err := os.Stat(full); err != nil {
					t.Errorf("resource path %q does not exist: %v", r, err)
					continue
				}
				listed[readMeta(t, full).Metadata.Name] = true
			}

			covered := map[string]bool{}
			for _, r := range kt.Results {
				if !r.IsValidatingPolicy {
					t.Errorf("%s: isValidatingPolicy must be true for ValidatingPolicy tests", r.Policy)
				}
				if !policyNames[r.Policy] {
					t.Errorf("result names policy %q, which is not in policies: %v", r.Policy, kt.Policies)
				}
				if r.Result != "pass" && r.Result != "fail" {
					t.Errorf("%v: result must be pass or fail, got %q", r.Resources, r.Result)
				}
				for _, name := range r.Resources {
					covered[name] = true
					if !listed[name] {
						t.Errorf("result names resource %q, which is not in resources", name)
					}
					want, ok := byName[name]
					if !ok {
						t.Errorf("resource %q has no entry in cases.yaml", name)
						continue
					}
					if r.Kind != want.kind {
						t.Errorf("%s: kind %q, cases.yaml says %q", name, r.Kind, want.kind)
					}
					expected := want.baseline
					if strict {
						expected = want.strict
					}
					if r.Result != expected {
						t.Errorf("%s: expects %s, cases.yaml says %s", name, r.Result, expected)
					}
				}
			}
			for name := range listed {
				if !covered[name] {
					t.Errorf("resource %q is listed but no result checks it", name)
				}
			}
		})
	}
}
