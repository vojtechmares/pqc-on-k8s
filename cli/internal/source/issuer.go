package source

import (
	"context"
	"encoding/json"
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"pqc-on-k8s.dev/cli/internal/check"
)

// IssuerKeysPath is where the API server publishes the public keys of the
// service account issuer, the keys that verify service account tokens.
const IssuerKeysPath = "/openid/v1/jwks"

const issuerKeysName = "service-account-issuer"

// issuerKeys wraps a JSON Web Key Set as a ServiceAccountIssuerKeys object,
// so that the engine checks it like a resource. It returns nil when raw is
// not a key set.
func issuerKeys(raw map[string]interface{}) *unstructured.Unstructured {
	keys, ok := raw["keys"].([]interface{})
	if !ok || len(keys) == 0 {
		return nil
	}
	for _, k := range keys {
		m, _ := k.(map[string]interface{})
		if _, ok := m["kty"].(string); !ok {
			return nil
		}
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": check.GroupPQC + "/v1",
		"kind":       check.KindIssuerKeys,
		"metadata":   map[string]interface{}{"name": issuerKeysName},
		"keys":       keys,
	}}
}

// fetchIssuerKeys reads the key set from the API server. Reading it needs get on
// the non-resource URL /openid/v1/jwks, which the default
// system:service-account-issuer-discovery ClusterRole grants.
func (c *Cluster) fetchIssuerKeys(ctx context.Context) (*unstructured.Unstructured, error) {
	body, err := c.getPath(ctx, IssuerKeysPath)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", IssuerKeysPath, err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("%s: %w", IssuerKeysPath, err)
	}
	o := issuerKeys(raw)
	if o == nil {
		return nil, fmt.Errorf("%s holds no keys", IssuerKeysPath)
	}
	return o, nil
}
