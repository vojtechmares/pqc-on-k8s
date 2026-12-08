package source

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"pqc-on-k8s.dev/cli/internal/check"
)

// stubDiscovery answers only ServerPreferredResources, the one discovery
// call the scanner makes. Any other call panics on the nil embedded interface,
// which keeps the test honest about what the code depends on.
type stubDiscovery struct {
	discovery.DiscoveryInterface
	lists []*metav1.APIResourceList
	err   error
}

func (s stubDiscovery) ServerPreferredResources() ([]*metav1.APIResourceList, error) {
	return s.lists, s.err
}

func obj(apiVersion, kind, ns, name string, spec map[string]interface{}) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata":   map[string]interface{}{"name": name, "namespace": ns},
	}}
	for k, v := range spec {
		o.Object[k] = v
	}
	return o
}

func newTestCluster(t *testing.T, disc stubDiscovery, objs ...runtime.Object) *Cluster {
	t.Helper()
	listKinds := map[schema.GroupVersionResource]string{
		{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}:       "CertificateList",
		{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses"}:        "IngressList",
		{Group: "traefik.io", Version: "v1alpha1", Resource: "ingressroutes"}:     "IngressRouteList",
		{Group: "", Version: "v1", Resource: "secrets"}:                           "SecretList",
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}: "GatewayList",
		{Group: "ingress.pomerium.io", Version: "v1", Resource: "pomerium"}:       "PomeriumList",
		{Group: "", Version: "v1", Resource: "configmaps"}:                        "ConfigMapList",
		{Group: "", Version: "v1", Resource: "namespaces"}:                        "NamespaceList",
		{Group: "", Version: "v1", Resource: "pods"}:                              "PodList",
	}
	return &Cluster{
		dyn:     dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, objs...),
		disc:    disc,
		getPath: notServed,
	}
}

func notServed(_ context.Context, path string) ([]byte, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{}, path)
}

func served() []*metav1.APIResourceList {
	return []*metav1.APIResourceList{
		{GroupVersion: "cert-manager.io/v1", APIResources: []metav1.APIResource{
			{Name: "certificates", Kind: "Certificate", Namespaced: true},
			{Name: "certificates/status", Kind: "Certificate", Namespaced: true}, // subresource, must be ignored
		}},
		{GroupVersion: "networking.k8s.io/v1", APIResources: []metav1.APIResource{
			{Name: "ingresses", Kind: "Ingress", Namespaced: true},
		}},
		{GroupVersion: "traefik.io/v1alpha1", APIResources: []metav1.APIResource{
			{Name: "ingressroutes", Kind: "IngressRoute", Namespaced: true},
		}},
		// Gateway API and every other controller CRD are deliberately not served.
	}
}

func TestListSkipsKindsTheClusterDoesNotServe(t *testing.T) {
	c := newTestCluster(t, stubDiscovery{lists: served()},
		obj("cert-manager.io/v1", "Certificate", "prod", "web", nil),
		obj("traefik.io/v1alpha1", "IngressRoute", "prod", "web", nil),
	)
	got, notes, err := c.List(context.Background(), "", check.Registry())
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 0 {
		t.Errorf("unserved kinds must be skipped silently, got notes: %+v", notes)
	}
	kinds := map[string]bool{}
	for _, o := range got {
		kinds[o.GetKind()] = true
		if o.GetAPIVersion() == "" {
			t.Errorf("%s lost its apiVersion", o.GetKind())
		}
	}
	if !kinds["Certificate"] || !kinds["IngressRoute"] || len(got) != 2 {
		t.Fatalf("want exactly a Certificate and an IngressRoute, got %v", kinds)
	}
}

func TestListHonoursNamespace(t *testing.T) {
	c := newTestCluster(t, stubDiscovery{lists: served()},
		obj("cert-manager.io/v1", "Certificate", "prod", "a", nil),
		obj("cert-manager.io/v1", "Certificate", "staging", "b", nil),
	)
	got, _, err := c.List(context.Background(), "prod", check.Registry())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].GetNamespace() != "prod" {
		t.Fatalf("want only the prod Certificate, got %d objects", len(got))
	}
}

func TestListToleratesPartialDiscoveryFailure(t *testing.T) {
	// A broken aggregated API makes discovery return both data and an error.
	c := newTestCluster(t, stubDiscovery{lists: served(), err: errors.New("unable to retrieve metrics.k8s.io/v1beta1")},
		obj("cert-manager.io/v1", "Certificate", "prod", "web", nil),
	)
	got, _, err := c.List(context.Background(), "", check.Registry())
	if err != nil {
		t.Fatalf("partial discovery failure must not abort the scan: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want the Certificate, got %d objects", len(got))
	}
}

func TestListFailsWhenDiscoveryReturnsNothing(t *testing.T) {
	c := newTestCluster(t, stubDiscovery{err: errors.New("connection refused")})
	if _, _, err := c.List(context.Background(), "", check.Registry()); err == nil {
		t.Fatal("want an error when discovery returns nothing at all")
	}
}

// The Cluster must hand the scanner the public certificate only.
func TestGetTLSSecretReturnsCertificateOnly(t *testing.T) {
	secret := obj("v1", "Secret", "prod", "web-tls", map[string]interface{}{
		"type": "kubernetes.io/tls",
		"data": map[string]interface{}{
			"tls.crt": base64.StdEncoding.EncodeToString([]byte("CERT-PEM")),
			"tls.key": base64.StdEncoding.EncodeToString([]byte("PRIVATE-KEY-PEM")),
		},
	})
	c := newTestCluster(t, stubDiscovery{lists: served()}, secret)

	got, err := c.GetTLSSecret("prod", "web-tls")
	if err != nil {
		t.Fatal(err)
	}
	if string(got.CertPEM) != "CERT-PEM" || got.Type != "kubernetes.io/tls" {
		t.Fatalf("unexpected secret: %+v", got)
	}
	// TLSSecret has no field for the private key, so it cannot leak through it.
	if string(got.CertPEM) == "PRIVATE-KEY-PEM" {
		t.Fatal("tls.key must never be returned")
	}

	if _, err := c.GetTLSSecret("prod", "missing"); !errors.Is(err, check.ErrSecretNotFound) {
		t.Fatalf("a missing Secret must map to ErrSecretNotFound, got %v", err)
	}
	if _, err := c.GetTLSSecret("staging", "web-tls"); !errors.Is(err, check.ErrSecretNotFound) {
		t.Fatalf("a Secret in another namespace must not be found, got %v", err)
	}
}

// End to end through the engine: cluster objects in, a PQC004 out.
func TestClusterScanFindsWeakCertificateBehindRoute(t *testing.T) {
	c := newTestCluster(t, stubDiscovery{lists: served()},
		obj("cert-manager.io/v1", "Certificate", "prod", "web", map[string]interface{}{
			"spec": map[string]interface{}{
				"secretName": "web-tls",
				"privateKey": map[string]interface{}{"algorithm": "RSA", "size": int64(2048)},
			},
		}),
		obj("traefik.io/v1alpha1", "IngressRoute", "prod", "web", map[string]interface{}{
			"spec": map[string]interface{}{"tls": map[string]interface{}{"secretName": "web-tls"}},
		}),
	)
	listed, _, err := c.List(context.Background(), "", check.Registry())
	if err != nil {
		t.Fatal(err)
	}
	res := check.New(check.Options{}).Run(listed)
	var pqc001, pqc004 int
	for _, f := range res.Findings {
		switch f.RuleID {
		case check.RuleCertificateKey:
			pqc001++
		case check.RuleReferenceWeakKey:
			pqc004++
		}
	}
	if pqc001 != 1 || pqc004 != 1 {
		t.Fatalf("want one PQC001 and one PQC004, got %+v", res.Findings)
	}
}

// ConfigMaps are listed by name and label only, and only the Cilium and Istio
// mesh configurations are kept. Controller owned Pods are dropped while
// listing. A namespace filter limits Namespaces to the one named.
func TestListKeepsOnlyObjectsInScope(t *testing.T) {
	lists := append(served(), &metav1.APIResourceList{
		GroupVersion: "v1",
		APIResources: []metav1.APIResource{
			{Name: "configmaps", Kind: "ConfigMap", Namespaced: true},
			{Name: "namespaces", Kind: "Namespace", Namespaced: false},
			{Name: "pods", Kind: "Pod", Namespaced: true},
		},
	})
	yes := true
	owned := obj("v1", "Pod", "prod", "web-abc", nil)
	owned.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web", UID: "1", Controller: &yes}})
	istio := obj("v1", "ConfigMap", "istio-system", "istio", map[string]interface{}{"data": map[string]interface{}{"mesh": "trustDomain: cluster.local"}})
	istio.SetLabels(map[string]string{"istio.io/rev": "default"})
	injector := obj("v1", "ConfigMap", "istio-system", "istio-sidecar-injector", map[string]interface{}{"data": map[string]interface{}{"config": "x"}})
	injector.SetLabels(map[string]string{"istio.io/rev": "default"})
	c := newTestCluster(t, stubDiscovery{lists: lists},
		obj("v1", "ConfigMap", "kube-system", "cilium-config", map[string]interface{}{"data": map[string]interface{}{"enable-wireguard": "true"}}),
		istio, injector,
		obj("v1", "ConfigMap", "prod", "app-settings", map[string]interface{}{"data": map[string]interface{}{"mesh": "x"}}),
		obj("v1", "Namespace", "", "prod", nil),
		obj("v1", "Namespace", "", "staging", nil),
		obj("v1", "Pod", "prod", "bare", nil),
		owned,
	)
	got, notes, err := c.List(context.Background(), "", check.Registry())
	if err != nil || len(notes) != 0 {
		t.Fatalf("err=%v notes=%+v", err, notes)
	}
	names := map[string]bool{}
	for _, o := range got {
		names[o.GetKind()+"/"+o.GetName()] = true
	}
	for _, want := range []string{"ConfigMap/cilium-config", "ConfigMap/istio", "Namespace/prod", "Namespace/staging", "Pod/bare"} {
		if !names[want] {
			t.Errorf("missing %s in %v", want, names)
		}
	}
	for _, not := range []string{"ConfigMap/istio-sidecar-injector", "ConfigMap/app-settings", "Pod/web-abc"} {
		if names[not] {
			t.Errorf("%s is out of scope but was listed", not)
		}
	}

	got, _, err = c.List(context.Background(), "prod", check.Registry())
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range got {
		if o.GetKind() == "Namespace" && o.GetName() != "prod" {
			t.Errorf("namespace filter prod listed Namespace %s", o.GetName())
		}
	}
}

// Pomerium is cluster scoped. A namespace filter must not hide it, because a
// cluster scoped resource can reference Secrets in any namespace.
func TestListIncludesClusterScopedKindsWhenNamespaceIsSet(t *testing.T) {
	lists := append(served(), &metav1.APIResourceList{
		GroupVersion: "ingress.pomerium.io/v1",
		APIResources: []metav1.APIResource{{Name: "pomerium", Kind: "Pomerium", Namespaced: false}},
	})
	pomerium := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "ingress.pomerium.io/v1",
		"kind":       "Pomerium",
		"metadata":   map[string]interface{}{"name": "global"},
		"spec":       map[string]interface{}{"certificates": []interface{}{"prod/web-tls"}},
	}}
	c := newTestCluster(t, stubDiscovery{lists: lists},
		obj("cert-manager.io/v1", "Certificate", "prod", "a", nil),
		obj("cert-manager.io/v1", "Certificate", "staging", "b", nil),
	)
	// The fake client files constructor objects under a guessed plural
	// ("pomeriums"). Pomerium's real plural is "pomerium", so create it there.
	gvr := schema.GroupVersionResource{Group: "ingress.pomerium.io", Version: "v1", Resource: "pomerium"}
	if _, err := c.dyn.Resource(gvr).Create(context.Background(), pomerium, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	got, _, err := c.List(context.Background(), "prod", check.Registry())
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, o := range got {
		kinds[o.GetKind()]++
	}
	if kinds["Pomerium"] != 1 || kinds["Certificate"] != 1 || len(got) != 2 {
		t.Fatalf("want the cluster scoped Pomerium and only the prod Certificate, got %v", kinds)
	}
}

func TestListReadsTheIssuerKeys(t *testing.T) {
	c := newTestCluster(t, stubDiscovery{lists: served()})
	c.getPath = func(_ context.Context, path string) ([]byte, error) {
		if path != IssuerKeysPath {
			t.Errorf("unexpected path %s", path)
		}
		return []byte(`{"keys":[{"use":"sig","kty":"EC","kid":"a","alg":"ES256","crv":"P-256","x":"AA","y":"AA"}]}`), nil
	}
	got, notes, err := c.List(context.Background(), "", check.Registry())
	if err != nil || len(notes) != 0 {
		t.Fatalf("err=%v notes=%+v", err, notes)
	}
	if len(got) != 1 || got[0].GetKind() != check.KindIssuerKeys || got[0].GetAPIVersion() != check.GroupPQC+"/v1" {
		t.Fatalf("want one %s object, got %+v", check.KindIssuerKeys, got)
	}
}

func TestListNotesForbiddenIssuerKeys(t *testing.T) {
	c := newTestCluster(t, stubDiscovery{lists: served()})
	c.getPath = func(_ context.Context, path string) ([]byte, error) {
		return nil, apierrors.NewForbidden(schema.GroupResource{}, path, errors.New("no access"))
	}
	got, notes, err := c.List(context.Background(), "", check.Registry())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 || len(notes) != 1 || notes[0].Kind != check.GroupPQC+"/"+check.KindIssuerKeys {
		t.Fatalf("want a note and no object, got objects=%d notes=%+v", len(got), notes)
	}
}

func TestLoadFilesReadsAKeySet(t *testing.T) {
	f, err := LoadFiles([]string{"-"}, strings.NewReader(`{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Objects) != 1 || f.Objects[0].GetKind() != check.KindIssuerKeys {
		t.Fatalf("want one %s object, got %+v", check.KindIssuerKeys, f.Objects)
	}
	// A document without a kind that is not a key set is still skipped.
	f, err = LoadFiles([]string{"-"}, strings.NewReader(`{"keys":["a"]}`))
	if err != nil || len(f.Objects) != 0 {
		t.Fatalf("want nothing loaded, got %v %+v", err, f.Objects)
	}
}
