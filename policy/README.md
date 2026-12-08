# policy

Kyverno policies for post-quantum readiness of TLS in Kubernetes. They are CEL based
`ValidatingPolicy` resources (`policies.kyverno.io/v1`, Kyverno 1.20 or newer). The older
`ClusterPolicy` type is deprecated, so none are provided.

Full documentation: <https://www.pqc-on-k8s.dev/guides/kyverno-policies/>

## Layout

```text
kyverno/
  baseline/          key policies: no RSA of 2048 bits or less (PQC001, PQC002)
  strict/            key policies: only ECDSA P-384, use instead of baseline, includes pod certificates (PQC011)
  no-effect/         warns about cert-manager annotations on HTTPRoute and GRPCRoute (PQC003)
  controllers/       the same warning for Traefik, Contour, Kong, Cilium, Pomerium, Citrix, F5 CIS, Avi AKO, Skipper, Istio, APISIX, NGINX Inc, Emissary
  meshes/            opt-in checks for Istio, Linkerd, Consul, Kuma, Cilium, Calico and Submariner (PQC008 to PQC011)
  meshes/strict/     the strict variant of the Istio workload key check
  platform/          opt-in kubeadm, kubelet, k0s and kube-apiserver checks (PQC009, PQC012, PQC013)
  platform/strict/   the strict variant of the kubeadm key algorithm check
  cloud/             opt-in AWS load balancer security policy checks (PQC009)
  data/              opt-in CloudNativePG, Strimzi and RabbitMQ TLS checks (PQC009)
  gateways/          opt-in Envoy Gateway and Traefik TLS checks, from clients and to backends (PQC009)
  profiles/          kustomize overlays: baseline, strict, baseline-enforce, strict-enforce
  kustomization.yaml default install: the baseline profile in Audit mode
tests/
  cases.yaml         expected result of every fixture, per profile
  fixtures/          one resource per file, shared with the Go tests in ../cli
  celcheck/          Go module that evaluates the policy CEL against the fixtures
  certificate-*/     Kyverno CLI tests for the Certificate policies
```

## Install

```sh
kubectl apply -k policy/kyverno                          # baseline, Audit
kubectl apply -k policy/kyverno/profiles/strict          # strict, Audit
kubectl apply -k policy/kyverno/profiles/baseline-enforce  # baseline, Deny
kubectl apply -f policy/kyverno/controllers/traefik-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/meshes/istio-peerauthentication-mtls.yaml
kubectl apply -k policy/kyverno/data                     # every database and broker check
```

Policies are applied in **Audit** mode by default. The enforce profiles switch only the key
policies to Deny, the no-effect and opt-in policies always stay in Audit. The opt-in policies in
`meshes/`, `platform/`, `cloud/`, `data/` and `gateways/` are not in any profile: apply the files
for what you run, or edit the directory's `kustomization.yaml` and apply the directory.

## Behaviour worth knowing

- cert-manager issues **RSA 2048** when `spec.privateKey` or the key annotations are not set. The
  policies treat "not set" as RSA 2048, so they flag it.
- The Ingress and Gateway policies only look at resources cert-manager acts on: an issuer
  annotation, and TLS configured. A plain Ingress is ignored.
- The no-effect policies exist because cert-manager's documentation does not describe reading
  certificate annotations from HTTPRoute or controller specific resources. They warn only.
- A single-resource policy cannot follow a Secret reference to its Certificate. The CLI in
  `../cli` does.
- The policies on pods and workloads turn off Kyverno's automatic rules for pod controllers and
  list the workload kinds themselves. Pods, ReplicaSets and Jobs that a controller owns are
  skipped, their owner is checked.
  The mirror Pods of static Pods name their Node as controller and are checked themselves.
- The Istio workload key policies match the mesh settings in the ConfigMap `istio` or
  `istio-<revision>` with regular expressions on `data.mesh`, and the kubeadm and kubelet
  policies do the same on `kubeadm-config` and `kubelet-config`. The CLI parses the YAML instead.
- The CAs of webhooks and aggregated APIs, the service account issuer keys and image signing keys
  are checked by the CLI only.

## Tests

```sh
make test-policy        # from the repository root, uses -count=1 on purpose
```

This evaluates the CEL of every policy against all fixtures with `cel-go`, for both profiles and
with numbers decoded as floats and as integers. It checks logic and syntax, not Kyverno itself.

`kyverno test policy/tests` runs the Kyverno CLI tests. They were written for Kyverno CLI 1.20 and
have not been run yet. The Go tests check that their paths, resource names and expected results
are consistent with the policies, the fixtures and `cases.yaml`.

The policy manifests, including the opt-in policies, were also checked against the
`ValidatingPolicy` CRD schema of Kyverno v1.20.0 (`config/crds/policies.kyverno.io/policies.kyverno.io_validatingpolicies.yaml`, version
`v1`): no unknown fields, no missing required fields, valid enum values. That check used a
throwaway script and is not part of the repository's tests. The shape of the `kyverno-test.yaml`
files was compared by hand with the upstream `test/cli/test-validating-policy` examples.
