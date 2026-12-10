# Kyverno

Optional. The project's Kyverno policies check one resource at a time, so they cannot follow a
Secret reference, decode a PEM CA bundle or read the service account issuer keys. `scan.sh` does
all of that, so treat Kyverno as a cross-check and as a way to keep things fixed, not as the main
scan. The policies are CEL `ValidatingPolicy` resources (`policies.kyverno.io/v1`), which need
Kyverno, or the Kyverno CLI, 1.20 or newer. Check with `kyverno version`.

## Contents

- [Get the policies](#get-the-policies)
- [Cross-check with the Kyverno CLI](#cross-check-with-the-kyverno-cli)
- [Read the reports of an installed Kyverno](#read-the-reports-of-an-installed-kyverno)
- [Install the policies to keep things fixed](#install-the-policies-to-keep-things-fixed)

## Get the policies

They live in the `policy/kyverno` directory of <https://github.com/vojtechmares/pqc-on-k8s>. Ask
before downloading them, then render the profile and the opt-in sets that match what the scan
found:

```sh
W="${TMPDIR:-/tmp}/pqc-k8s-readiness"
git clone --depth 1 https://github.com/vojtechmares/pqc-on-k8s "$W/repo"
P="$W/repo/policy/kyverno"
{ kubectl kustomize "$P/profiles/baseline"          # or profiles/strict
  echo ---; kubectl kustomize "$P/controllers"        # cert-manager annotations that do nothing, per controller
  echo ---; kubectl kustomize "$P/platform"           # kubeadm, kubelet, k0s, kube-apiserver
} > "$W/policies.yaml"
# kyverno apply reads only policies: keep the ValidatingPolicy documents
yq 'select(.kind == "ValidatingPolicy")' "$W/policies.yaml" > "$W/validating-policies.yaml"
# without yq, with PyYAML
python3 -I -c 'import sys, yaml; docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d.get("kind") == "ValidatingPolicy"]; sys.stdout.write(yaml.safe_dump_all(docs))' "$W/policies.yaml" > "$W/validating-policies.yaml"
```

The directories also render the ClusterRoles of their `kyverno-rbac.yaml`. The Kyverno CLI does not
accept them: with them in the file, `kyverno apply` loads no policy and reports `pass: 0, fail: 0`
without an error. Keep `policies.yaml` for `kubectl apply`, which needs the ClusterRoles, and give
`validating-policies.yaml` to `kyverno apply`.

The other opt-in sets are `meshes` (Istio, Linkerd, Consul, Kuma, Cilium, Calico, Submariner),
`cloud` (AWS load balancers), `data` (CloudNativePG, Strimzi, RabbitMQ) and `gateways` (Envoy
Gateway, Traefik). For the strict profile, use `meshes/strict/` and `platform/strict/` in place of
the files they replace: the Istio workload key and kubeadm key algorithm policies.

## Cross-check with the Kyverno CLI

The CLI evaluates the policies against resource files and changes nothing. For manifests, use the
rendered files. For a cluster, use what `collect.sh` read, without its pseudo resources:

```sh
W="${TMPDIR:-/tmp}/pqc-k8s-readiness"
jq -r '.items[] | select(.apiVersion | startswith("pqc-on-k8s.dev/") | not) | del(.pqcParsed) | "---", tojson' \
  "$W/all.json" > "$W/resources.yaml"
kyverno apply "$W/validating-policies.yaml" --resource "$W/resources.yaml" --remove-color  # add --table for a table
```

It prints `policy <name> -> resource <namespace>/<Kind>/<name> failed:` for each failure, then a
`pass: N, fail: N, ...` line, and exits with 1 when any policy fails. The policy names map to the
rule IDs through their `pqc-on-k8s.dev/rule-id` annotation. A failure there that `scan.sh` did not
report is worth a look. The reverse is expected, since the policies cover less.

Seen with Kyverno CLI 1.20.0, on 8 and 9 December 2026:

- `kyverno apply --cluster` evaluated no resources with these policies, so use resource files as
  above.
- Given as files, `Gateway` (Gateway API and Istio), Consul `Mesh` and `ProxyDefaults`, Pomerium and
  AWS `IngressClassParams` get no policy result, so `pqc-gateway-key-annotations` is not evaluated
  for Gateway resources given as files. Without a cluster the CLI guesses each resource name from
  its kind (Kubernetes' `UnsafeGuessKindToResource`), and guesses `gatewaies`, `meshs`,
  `proxydefaultses`, `pomeriums` and `ingressclassparamses`, which match no resource. In a cluster
  these kinds are evaluated, and the other kinds match the expected results.
- Two resources with the same kind, namespace and name in the input make the CLI panic. Collected
  cluster resources are unique, but concatenated manifests may not be.

## Read the reports of an installed Kyverno

If Kyverno runs in the cluster with these policies, its reports hold the results. This is read
only:

```sh
kubectl get validatingpolicies.policies.kyverno.io | grep -E 'NAME|^pqc-'
kubectl get policyreports.wgpolicyk8s.io,clusterpolicyreports.wgpolicyk8s.io -A -o json | jq -r '.items[]
  | .scope as $s | .results[]? | select((.policy | startswith("pqc-")) and (.result == "fail" or .result == "warn"))
  | [.result, .policy, "\($s.kind) \($s.namespace // "")/\($s.name)", .message] | @tsv'
```

A policy whose `READY` column is `false` produces no reports. Its status says why:
`kubectl get validatingpolicy <name> -o jsonpath='{.status.conditionStatus.conditions}'`. A common
reason is that Kyverno lacks the RBAC to read a custom resource kind, such as Gateway API
resources. The policy directories ship `kyverno-rbac.yaml`, a ClusterRole aggregated into Kyverno's
reports controller that grants get, list and watch on those resources. Its install is in
[Install the policies](#install-the-policies-to-keep-things-fixed).

Kyverno writes a report when a resource is created or changed. A resource that existed before its
policy may get none for a while. In tests the background scan (one hour by default,
`features.backgroundScan.backgroundScanInterval` in the Helm values) was not reliable: some
resources had a report within seconds, others none after several minutes, even at a one-minute
interval. A change always produced the report. To get one now, touch the resource, for example
`kubectl annotate ingress --all -A pqc-on-k8s.dev/scan=1 --overwrite`. That changes objects, so ask
the user first.

The platform policies check `kube-system` objects, which Kyverno's Helm chart leaves out of
admission by default. Without the values in [Install](#install-the-policies-to-keep-things-fixed),
their reports come only from the background scan.

## Install the policies to keep things fixed

This is a change, so it goes through the user's delivery model and needs their approval. Start in
Audit mode, which is the default of every policy, and fix what the reports show. Switch the key
policies to Deny later with the `baseline-enforce` or `strict-enforce` profile, as a planned
step (class B): Deny rejects creates and updates, including Certificate renewals that touch the
resource.

- **GitOps.** Add a Kustomize remote base to the repository, pinned to a commit or tag, and let the
  tool sync it:

  ```yaml
  apiVersion: kustomize.config.k8s.io/v1beta1
  kind: Kustomization
  resources:
    - https://github.com/vojtechmares/pqc-on-k8s//policy/kyverno/profiles/baseline?ref=<commit-or-tag>
  ```

  Or copy the rendered `policies.yaml` into the repository, if the user prefers vendored files.
- **Imperative.** `kubectl apply -f "$W/policies.yaml"`, or a Makefile target that does the same.
  Run it only when the user says so.

Whichever way, the directory's `kyverno-rbac.yaml` must come with the policies from it. `kubectl
apply -k` brings it through the kustomization, and a single file needs that file applied too.
Without it, Audit mode writes no reports for the custom resources the policies check. Deny at
admission works without it. The `platform/` policies need none.

Every policy sets `failurePolicy: Ignore`, also the enforce profiles. If Kyverno cannot be reached,
the request goes through unchecked. Tell the user this when you install. To fail closed, the user
changes the policy to `failurePolicy: Fail`.

To evaluate the platform policies on `kube-system` objects at admission, the Kyverno Helm release
needs these values. They change the user's Helm values, so they go through the same delivery model
and need approval:

```yaml
config:
  resourceFiltersExcludeNamespaces: [kube-system]
  webhooks:
    namespaceSelector:
      matchExpressions: []
```

After installing, check that every policy was accepted and shows `READY` true, as above. If the API
server rejects a policy, report the error to the user instead of editing the policy.
