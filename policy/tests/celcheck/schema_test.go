package celcheck

import (
	"fmt"
	"math"
	"os"
	"testing"

	"sigs.k8s.io/yaml"
)

// schemaFile is the v1 OpenAPI schema of the ValidatingPolicy CRD of Kyverno
// v1.20.0, see its header for the source.
const schemaFile = "testdata/validatingpolicy-v1.schema.yaml"

// TestPolicySchema checks every ValidatingPolicy against the v1 schema of the
// CRD: no unknown fields, no missing required fields, value types and enum
// values as the API server would check them. A misspelled or outdated field
// makes the API server reject the whole file, so this catches it before
// anything is applied.
func TestPolicySchema(t *testing.T) {
	raw, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]interface{}
	if err := yaml.Unmarshal(raw, &root); err != nil {
		t.Fatalf("%s: %v", schemaFile, err)
	}
	for _, p := range loadPolicies(t) {
		t.Run(p.Metadata.Name, func(t *testing.T) {
			if got := p.raw["apiVersion"]; got != "policies.kyverno.io/v1" {
				t.Errorf("apiVersion is %v, want policies.kyverno.io/v1", got)
			}
			var errs []string
			checkValue("", p.raw, root, &errs)
			for _, e := range errs {
				t.Error(e)
			}
		})
	}
}

// checkValue validates v against the OpenAPI schema s and appends a message
// for every violation. It follows the rules the API server applies to CRDs:
// fields not in the schema are errors unless additionalProperties or
// x-kubernetes-preserve-unknown-fields allows them.
func checkValue(path string, v interface{}, s map[string]interface{}, errs *[]string) {
	if s == nil {
		return
	}
	if preserve, _ := s["x-kubernetes-preserve-unknown-fields"].(bool); preserve {
		return
	}
	where := path
	if where == "" {
		where = "<root>"
	}
	if enum, ok := s["enum"].([]interface{}); ok && !inList(enum, v) {
		*errs = append(*errs, fmt.Sprintf("%s: value %v is not one of %v", where, v, enum))
	}

	typ, _ := s["type"].(string)
	props, _ := s["properties"].(map[string]interface{})
	if intOrString, _ := s["x-kubernetes-int-or-string"].(bool); intOrString {
		switch v.(type) {
		case string, float64, int64:
			return
		}
		*errs = append(*errs, fmt.Sprintf("%s: want int or string, got %T", where, v))
		return
	}

	switch typ {
	case "", "object":
		if typ == "" && props == nil {
			return
		}
		obj, ok := v.(map[string]interface{})
		if !ok {
			if typ == "object" {
				*errs = append(*errs, fmt.Sprintf("%s: want object, got %T", where, v))
			}
			return
		}
		// An object without properties or additionalProperties takes any
		// content. That is metadata: the API server checks it as ObjectMeta.
		if props == nil && s["additionalProperties"] == nil {
			return
		}
		for _, name := range stringList(s["required"]) {
			if _, ok := obj[name]; !ok {
				*errs = append(*errs, fmt.Sprintf("%s: required field %q is missing", where, name))
			}
		}
		for key, val := range obj {
			child := key
			if path != "" {
				child = path + "." + key
			}
			if sub, ok := props[key].(map[string]interface{}); ok {
				checkValue(child, val, sub, errs)
				continue
			}
			switch ap := s["additionalProperties"].(type) {
			case map[string]interface{}:
				checkValue(child, val, ap, errs)
			case bool:
				if !ap {
					*errs = append(*errs, fmt.Sprintf("%s: unknown field", child))
				}
			default:
				*errs = append(*errs, fmt.Sprintf("%s: unknown field", child))
			}
		}
	case "array":
		list, ok := v.([]interface{})
		if !ok {
			*errs = append(*errs, fmt.Sprintf("%s: want array, got %T", where, v))
			return
		}
		items, _ := s["items"].(map[string]interface{})
		for i, e := range list {
			checkValue(fmt.Sprintf("%s[%d]", path, i), e, items, errs)
		}
	case "string":
		if _, ok := v.(string); !ok {
			*errs = append(*errs, fmt.Sprintf("%s: want string, got %T", where, v))
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			*errs = append(*errs, fmt.Sprintf("%s: want boolean, got %T", where, v))
		}
	case "integer":
		if f, ok := v.(float64); !ok || f != math.Trunc(f) {
			*errs = append(*errs, fmt.Sprintf("%s: want integer, got %v", where, v))
		}
	case "number":
		if _, ok := v.(float64); !ok {
			*errs = append(*errs, fmt.Sprintf("%s: want number, got %T", where, v))
		}
	default:
		*errs = append(*errs, fmt.Sprintf("%s: schema has unsupported type %q", where, typ))
	}
}

func inList(list []interface{}, v interface{}) bool {
	for _, e := range list {
		if e == v {
			return true
		}
	}
	return false
}

func stringList(v interface{}) []string {
	list, _ := v.([]interface{})
	var out []string
	for _, e := range list {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
