# Fixing findings

Nothing in this file runs before the user approves the specific change (SKILL.md, ground rules 1
and 2). The read-only commands, `kubectl get` and `kubectl diff`, are fine once the user has allowed
cluster access.

## Contents

- [Find where a live object comes from](#find-where-a-live-object-comes-from)
- [Where to make the change](#where-to-make-the-change)
- [GitOps](#gitops)
- [Imperative](#imperative)
- [Cluster only](#cluster-only)
- [Recipes](#recipes)
- [Check a change before handing it over](#check-a-change-before-handing-it-over)

## Find where a live object comes from

A finding names a live object. Its fix belongs in whatever produced it. Read the object's metadata:

```sh
kubectl get <kind> <name> -n <namespace> -o json --show-managed-fields | jq '{
  managers: [.metadata.managedFields[]?.manager] | unique,
  owners: [.metadata.ownerReferences[]? | "\(.kind)/\(.name)"],
  labels: (.metadata.labels // {}) | with_entries(select(.key | test("helm|argocd|fluxcd|fleet|cattle|instance|managed-by|part-of"))),
  annotations: (.metadata.annotations // {}) | with_entries(select(.key | test("helm|argocd|fluxcd|fleet|cattle"))) }'
```

Do not run this on a Secret. Read it like this:

- **ownerReferences.** An operator or controller made the object, so fix its owner.
  - A Certificate owned by an Ingress or Gateway comes from cert-manager's shim: fix the
    annotations on the Ingress or Gateway.
  - Pods come from their workload.
  - Hubble and Cluster Mesh Secrets come from Cilium's Helm values.
  - Istio's mesh ConfigMap comes from the `meshConfig` in the Helm values or IstioOperator.
  - CloudNativePG, Strimzi and RabbitMQ settings live in their own custom resources.
- **Helm.** The label `app.kubernetes.io/managed-by: Helm`, or the annotations
  `meta.helm.sh/release-name` and `meta.helm.sh/release-namespace`, mark Helm. Fix the release's
  values. `helm get values <release> -n <namespace>` shows what was set, and only reads.
- **Argo CD.** The annotation `argocd.argoproj.io/tracking-id`, or the label
  `app.kubernetes.io/instance`, depending on the tracking method, names the Application.
- **Flux.** The labels `kustomize.toolkit.fluxcd.io/name` and `/namespace`, or
  `helm.toolkit.fluxcd.io/name` and `/namespace`, name the Kustomization or HelmRelease.
- **Fleet.** Fleet installs bundles as Helm releases, so look for the Helm annotations together
  with Fleet's GitRepo objects.
- **managedFields managers** show who last wrote which fields. `kubectl get` hides them without
  `--show-managed-fields`. The names vary by tool and version, and contain words such as `helm`,
  `argocd`, `kustomize-controller`, `helm-controller` or `fleet`, or the name of an operator, such
  as `cert-manager-ingress-shim`. Managers starting with `kubectl` (`kubectl-create`,
  `kubectl-client-side-apply`, `kubectl-edit`) usually mean imperative changes.

Then find the files behind the GitOps object (all reads):

```sh
# Argo CD: repository, path or chart, revision and values files of each Application
kubectl get applications.argoproj.io -A -o json | jq -r '.items[] | "\(.metadata.namespace)/\(.metadata.name)\t" +
  ([(.spec.source // empty), (.spec.sources // [])[]] | map("\(.repoURL) \(.path // .chart // "") @\(.targetRevision // "HEAD") \(.helm.valueFiles // [] | join(","))") | join(" + "))'
# Flux: Kustomizations, HelmReleases and their sources
kubectl get kustomizations.kustomize.toolkit.fluxcd.io -A -o json | jq -r '.items[] | "\(.metadata.namespace)/\(.metadata.name)\t\(.spec.sourceRef.kind)/\(.spec.sourceRef.name) \(.spec.path // ".")"'
kubectl get helmreleases.helm.toolkit.fluxcd.io -A -o json | jq -r '.items[] | "\(.metadata.namespace)/\(.metadata.name)\t\(.spec.chart.spec.chart // .spec.chartRef.name // "") values:\(.spec.values != null) valuesFrom:\([.spec.valuesFrom[]? | "\(.kind)/\(.name)"] | join(","))"'
kubectl get gitrepositories.source.toolkit.fluxcd.io -A -o json | jq -r '.items[] | "\(.metadata.namespace)/\(.metadata.name)\t\(.spec.url) \(.spec.ref // {} | tostring)"'
# Fleet: repositories and paths
kubectl get gitrepos.fleet.cattle.io -A -o json | jq -r '.items[] | "\(.metadata.namespace)/\(.metadata.name)\t\(.spec.repo) \(.spec.branch // .spec.revision // "") \(.spec.paths // [] | join(","))"'
```

A kind that is not installed returns an error. Skip it. If the source repository is not checked
out locally, tell the user which repository, path and file to change, or ask them to open it.
Confirm the source with the user whenever the signals disagree or are missing.

## Where to make the change

| The object comes from | Change |
| --- | --- |
| Your own plain manifests | the manifest |
| A Kustomize overlay over a base you own | the base, if every overlay should change, else a patch in the overlay |
| A Kustomize remote or shared base | a patch in your overlay, never the remote base |
| Your own Helm chart | the values, and the template if it does not expose the field |
| A third-party Helm chart | the values file the deployment uses. If the chart has no value for the field, patch the rendered output: a Kustomize overlay over `helm template`, Flux `HelmRelease` `spec.postRenderers` with Kustomize patches, or an Argo CD Kustomize source with `helmCharts`, which needs `--enable-helm` in Argo CD's Kustomize build options |
| An operator | the operator's custom resource or Helm values |
| cert-manager's shim | the annotations on the Ingress or Gateway |
| The cluster installer (kubeadm, K3s, RKE2, Talos, k0s, a managed service) | the installer configuration, as a planned change (class B) |

Keep changes minimal: change the field the finding names, in the file that owns it. Follow the
style of the file you edit.

## GitOps

1. Work in the repository the tool syncs from, on a branch if the user works with pull requests.
2. Make the approved edits. Show `git diff`.
3. Render what changed and scan it, see [the last section](#check-a-change-before-handing-it-over).
4. Commit, push or open a pull request only when the user asks. Use their commit conventions.
5. The tool rolls the change out once it reaches the tracked branch. Do not trigger a sync
   (`argocd app sync`, `flux reconcile`) unless the user asks. You may watch the status, which is
   read-only:

   ```sh
   kubectl get applications.argoproj.io -A -o custom-columns=APP:.metadata.name,SYNC:.status.sync.status,HEALTH:.status.health.status
   kubectl get kustomizations.kustomize.toolkit.fluxcd.io,helmreleases.helm.toolkit.fluxcd.io -A
   kubectl get gitrepos.fleet.cattle.io,bundles.fleet.cattle.io -A
   ```

6. Never `kubectl apply`, `patch` or `edit` an object that the tool manages. Argo CD with
   self-heal, Flux, and Fleet with drift correction revert it. Without that, it drifts from Git.

## Imperative

1. Find the command that deploys: a Makefile target, a script, `helm upgrade`, `kubectl apply -k`,
   or a CI job. Read it, so you know which files and values it uses.
2. Make the approved edits in those files. Show the diff.
3. Render and scan, see [the last section](#check-a-change-before-handing-it-over).
4. Give the user the deploy command. With cluster access, offer a preview first, which only
   reads: `kubectl diff -k <overlay>`, `kubectl diff -f <file>`, or `helm diff` if the plugin is
   installed.
5. Run the deploy command only when the user explicitly says so.

## Cluster only

Use this only when no source exists and the user wants the live object changed. A `kubectl patch`
lasts until Helm, an operator or the next deploy writes the object again. Say so.

```sh
kubectl patch <kind> <name> -n <namespace> --type merge -p '<patch>' --dry-run=server -o yaml | head -50   # preview
kubectl patch <kind> <name> -n <namespace> --type merge -p '<patch>'                                     # only on an explicit yes
```

## Recipes

cert-manager **Certificate** (PQC001):

```yaml
spec:
  privateKey:
    algorithm: ECDSA
    size: 384
    rotationPolicy: Always   # a new key at each issuance, the default since cert-manager 1.18
```

**Ingress or Gateway** that cert-manager acts on (PQC002). Charts usually take these through
something like `ingress.annotations` or `gateway.annotations`, so check the chart's values:

```yaml
metadata:
  annotations:
    cert-manager.io/private-key-algorithm: ECDSA
    cert-manager.io/private-key-size: "384"
```

**Annotations that do nothing** (PQC003): remove them, and create a Certificate whose
`secretName` the route or proxy references:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: <name>, namespace: <namespace of the route>}
spec:
  secretName: <the Secret the route references>
  dnsNames: [<hosts>]
  issuerRef: {name: <issuer>, kind: ClusterIssuer}
  privateKey: {algorithm: ECDSA, size: 384}
```

**Reissue.** cert-manager puts a new key in the Secret only when it issues again. Forcing it with
`cmctl renew <name> -n <namespace>` is class B: every client sees the new certificate right away,
and a public ACME CA may count it against its rate limits. Check that the issuer accepts ECDSA P-384
first. Some public ACME CAs differ in the key types they accept.

**Istio workload keys** (PQC011), in the values or IstioOperator that render the mesh
configuration:

```yaml
meshConfig:
  defaultConfig:
    proxyMetadata:
      ECC_SIGNATURE_ALGORITHM: ECDSA
      ECC_CURVE: P384
```

New keys come with the next certificate rotation or pod restart. Restarts are class B.

**Hybrid key exchange** (PQC009). Put the hybrid group first and keep a classical fallback, for
example Traefik:

```yaml
apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata: {name: default, namespace: <namespace>}
spec:
  curvePreferences: [X25519MLKEM768, X25519]
```

Removing a curve list is often the better fix, since current Go and Envoy versions offer
`X25519MLKEM768` by default. Follow the guide for each component. The AWS fix is an annotation or
`sslPolicy` value naming a policy with `-PQ-` in its name. CloudNativePG takes
`spec.postgresql.parameters.ssl_groups`.

**Class B and C findings** (PQC010, PQC012, PQC013, PQC014, kubelet and control plane flags).
Write the plan rather than the change:

- what changes, and where: the installer configuration or the node configuration;
- the order of the steps;
- what can break, and how to roll back;
- the guide to follow.

Edit the installer files, such as a kubeadm ClusterConfiguration, k0s.yaml or a Talos patch, only
on approval. Never roll them out yourself.

## Check a change before handing it over

```sh
SKILL=<skill>; W="${TMPDIR:-/tmp}/pqc-k8s-readiness/after"; rm -rf "$W"; mkdir -p "$W/rendered"
helm template <release> <chart> -n <namespace> -f <values> > "$W/rendered/out.yaml"   # or: kubectl kustomize <overlay> > ...
sh "$SKILL/scripts/manifests.sh" "$W" "$W/rendered"
sh "$SKILL/scripts/scan.sh" "$W" --profile <profile>
```

The fixed finding must be gone, and nothing new may appear. If the user allowed cluster access,
`kubectl diff` shows what the deploy will change. Then hand the change over as described for the
user's delivery model.
