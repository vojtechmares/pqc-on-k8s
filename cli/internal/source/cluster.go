package source

import (
	"context"
	"fmt"
	"sort"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/clientcmd"

	"pqc-on-k8s.dev/cli/internal/check"
)

// runtimeObject lets files.go name the callback type without importing
// the runtime package twice.
type runtimeObject = runtime.Object

var secretsGVR = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}

const listPageSize = 500

// Cluster reads resources from a live cluster using the caller's kubeconfig.
type Cluster struct {
	dyn  dynamic.Interface
	disc discovery.DiscoveryInterface
	// getPath reads a non-resource path of the API server.
	getPath func(ctx context.Context, path string) ([]byte, error)
	// Host is the API server address, for display only.
	Host string
}

// NewCluster builds a client from the standard kubeconfig rules. An empty
// kubeconfig path uses KUBECONFIG or ~/.kube/config, an empty context uses
// the current context.
func NewCluster(kubeconfig, kubeContext string) (*Cluster, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: kubeContext}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	cfg.QPS, cfg.Burst = 20, 40
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	disc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, err
	}
	getPath := func(ctx context.Context, path string) ([]byte, error) {
		return disc.RESTClient().Get().AbsPath(path).DoRaw(ctx)
	}
	return &Cluster{dyn: dyn, disc: disc, getPath: getPath, Host: cfg.Host}, nil
}

// Note is a non-fatal remark about a kind that could not be scanned.
type Note struct {
	Kind   string
	Reason string
}

// List lists every kind in specs that the cluster serves. Kinds the cluster
// does not serve (CRDs that are not installed) are skipped without a note.
// Kinds that fail to list, for example because of RBAC, produce a Note and
// the scan continues.
func (c *Cluster) List(ctx context.Context, namespace string, specs []check.KindSpec) ([]*unstructured.Unstructured, []Note, error) {
	lists, err := c.disc.ServerPreferredResources()
	if err != nil && len(lists) == 0 {
		return nil, nil, fmt.Errorf("API discovery: %w", err)
	}
	// err may be a partial discovery failure (for example a broken
	// aggregated API); the groups that did answer are still usable.

	type served struct {
		gvr        schema.GroupVersionResource
		namespaced bool
	}
	index := map[string]served{}
	for _, l := range lists {
		gv, perr := schema.ParseGroupVersion(l.GroupVersion)
		if perr != nil {
			continue
		}
		for _, r := range l.APIResources {
			if containsSlash(r.Name) {
				continue // subresource
			}
			index[gv.Group+"/"+r.Kind] = served{
				gvr:        gv.WithResource(r.Name),
				namespaced: r.Namespaced,
			}
		}
	}

	var (
		out   []*unstructured.Unstructured
		notes []Note
	)
	for _, spec := range specs {
		if spec.Group == check.GroupPQC {
			// Objects of this group are made by pqc-check, not served. Only the
			// issuer keys can be read from a cluster.
			if spec.Kind != check.KindIssuerKeys {
				continue
			}
			keys, ierr := c.fetchIssuerKeys(ctx)
			switch {
			case apierrors.IsNotFound(ierr):
				// The API server does not publish the key set, like a kind
				// the cluster does not serve.
			case ierr != nil:
				notes = append(notes, Note{Kind: spec.Group + "/" + spec.Kind, Reason: ierr.Error()})
			default:
				out = append(out, keys)
			}
			continue
		}
		s, ok := index[spec.Group+"/"+spec.Kind]
		if !ok {
			continue
		}
		var ri dynamic.ResourceInterface = c.dyn.Resource(s.gvr)
		if s.namespaced && namespace != "" {
			ri = c.dyn.Resource(s.gvr).Namespace(namespace)
		}
		queries := spec.Queries
		if len(queries) == 0 {
			queries = []check.ListQuery{{}}
		}
		// A namespace filter applies to Namespaces as the one named.
		onlyName := ""
		if spec.Group == "" && spec.Kind == "Namespace" && namespace != "" {
			onlyName = namespace
			queries = []check.ListQuery{{FieldSelector: "metadata.name=" + namespace}}
		}
		seen := map[string]bool{}
	queryLoop:
		for _, q := range queries {
			continueToken := ""
			for {
				list, lerr := ri.List(ctx, metav1.ListOptions{
					Limit: listPageSize, Continue: continueToken,
					FieldSelector: q.FieldSelector, LabelSelector: q.LabelSelector,
				})
				if lerr != nil {
					notes = append(notes, Note{Kind: spec.Group + "/" + spec.Kind, Reason: lerr.Error()})
					break queryLoop
				}
				for i := range list.Items {
					item := list.Items[i]
					// Lists drop per-item kind and apiVersion on some servers.
					item.SetAPIVersion(s.gvr.GroupVersion().String())
					item.SetKind(spec.Kind)
					id := item.GetNamespace() + "/" + item.GetName()
					// Drop what is out of scope here, so that large kinds such
					// as Pods do not stay in memory. Selectors are applied
					// again in code, in case a server ignores one.
					if seen[id] || (spec.Select != nil && !spec.Select(&item)) || (onlyName != "" && item.GetName() != onlyName) {
						continue
					}
					seen[id] = true
					out = append(out, &item)
				}
				continueToken = list.GetContinue()
				if continueToken == "" {
					break
				}
			}
		}
	}
	sort.SliceStable(notes, func(i, j int) bool { return notes[i].Kind < notes[j].Kind })
	return out, notes, nil
}

func containsSlash(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return true
		}
	}
	return false
}

// GetCertificate fetches one Secret by name and returns only the certificate
// under the first of keys it has (tls.crt when keys is empty). It never
// lists Secrets and never returns a private key.
func (c *Cluster) GetCertificate(namespace, name string, keys []string) (*check.TLSSecret, error) {
	obj, err := c.dyn.Resource(secretsGVR).Namespace(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, check.ErrSecretNotFound
		}
		return nil, err
	}
	return certificateFrom(obj, keys)
}

// GetTLSSecret is GetCertificate for tls.crt.
func (c *Cluster) GetTLSSecret(namespace, name string) (*check.TLSSecret, error) {
	return c.GetCertificate(namespace, name, nil)
}
