---
title: Kyverno policies
description: Kyverno policies for weak cert-manager keys and ignored annotations, with a strict ECDSA P-384 profile and opt-in checks for meshes, platforms and services.
section: Tools
order: 16
---

## What you get

The policies live in `policy/kyverno/` in this repository. They are CEL based
[`ValidatingPolicy`](https://kyverno.io/docs/policy-types/validating-policy/) resources
(`policies.kyverno.io/v1`), which is the current Kyverno policy type. The older `ClusterPolicy` type
is deprecated, so none are provided.

| Policy | Rule | Checks |
| --- | --- | --- |
| `pqc-certificate-rsa-min-size` | `PQC001` | `Certificate` private key is not RSA with 2048 bits or less. An unset `privateKey` counts as RSA 2048. |
| `pqc-ingress-key-annotations` | `PQC002` | An `Ingress` that cert-manager acts on does not produce an RSA key of 2048 bits or less. |
| `pqc-gateway-key-annotations` | `PQC002` | The same for `Gateway`, and `ListenerSet` where cert-manager supports it. |
| `pqc-httproute-annotations-no-effect` | `PQC003` | Warns about `cert-manager.io/` annotations on `HTTPRoute` and `GRPCRoute`. |
| `pqc-<controller>-annotations-no-effect` | `PQC003` | The same for Traefik, Contour, Kong, Cilium, Pomerium, Citrix, F5 BIG-IP CIS, Avi AKO, Skipper, Istio, Apache APISIX, NGINX Ingress Controller (F5) and Emissary-ingress. |
| `pqc-certificate-ecdsa-p384-only` | `PQC001` | **Strict.** Only ECDSA with size 384. |
| `pqc-ingress-key-annotations-ecdsa-p384-only` | `PQC002` | **Strict.** The Ingress annotations must request ECDSA 384. |
| `pqc-gateway-key-annotations-ecdsa-p384-only` | `PQC002` | **Strict.** The same for Gateway and ListenerSet. |
| `pqc-pod-certificate-ecdsa-p384-only` | `PQC011` | **Strict.** `podCertificate` volumes in pods and workloads must use `ECDSAP384`. See [pod certificates](/guides/pod-certificates). |

The rule IDs match the [`pqc-check` CLI](/guides/cli), so findings from both tools line up.

## Requirements

- **Kyverno 1.20 or newer.** Kyverno 1.20.0 is the latest release I checked, and it serves
  `ValidatingPolicy` as `policies.kyverno.io/v1`. On Kyverno 1.19 the same API was served as
  `v1beta1`, so change the `apiVersion` line there. I did not test that.
- cert-manager 1.x. ListenerSet support needs cert-manager 1.20 and is alpha.

## Install

Everything runs in **Audit** mode by default, so nothing is blocked while you look at the
reports. Audit never blocks a request, also when Kyverno is down:

```sh
# baseline profile, Audit mode
kubectl apply -k policy/kyverno

# add the controller specific warnings, only for the controllers you run
kubectl apply -f policy/kyverno/controllers/traefik-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml

# add the mesh checks, only for the meshes you run
kubectl apply -f policy/kyverno/meshes/istio-peerauthentication-mtls.yaml
kubectl apply -f policy/kyverno/meshes/kyverno-rbac.yaml
```

Each directory has a `kyverno-rbac.yaml` with a ClusterRole that lets Kyverno's reports
controller read the resources its policies check. The directory's `kustomization.yaml` includes
it, so `kubectl apply -k` brings it. When you apply a single file, also apply that directory's
`kyverno-rbac.yaml`. Without it Audit mode writes no reports for those resources. Deny at
admission works without it. The `platform/` policies need none.

Look at what would be flagged:

```sh
kubectl get policyreport,clusterpolicyreport -A | grep -i pqc
```

Kyverno writes a report for a resource when it is created or changed. For a resource that existed
before the policy it depends on Kyverno's background scan, and with Kyverno 1.20 that was not
reliable in my tests: some existing Ingresses had a report within seconds, others none after
several minutes, even with the scan interval
(`features.backgroundScan.backgroundScanInterval` in the Helm chart, one hour by default) set to
one minute. An update to the resource always produced the report at once, so touch the resources
you want to see, for example with `kubectl annotate ingress --all -A pqc-on-k8s.dev/scan=1 --overwrite`.

## Profiles

| Command | What it does |
| --- | --- |
| `kubectl apply -k policy/kyverno/profiles/baseline` | Baseline key policies and the no-effect policy, Audit. This is the default. |
| `kubectl apply -k policy/kyverno/profiles/baseline-enforce` | Same, with the key policies set to **Deny**. |
| `kubectl apply -k policy/kyverno/profiles/strict` | Strict key policies (only ECDSA P-384) and the no-effect policy, Audit. |
| `kubectl apply -k policy/kyverno/profiles/strict-enforce` | Same, with the key policies set to **Deny**. |

Pick one key profile. The strict policies replace the baseline ones, they are not meant to run
together. The no-effect policies always stay in Audit mode, because a warning about an annotation
that does nothing is not worth blocking a deploy for. The strict profiles also contain the pod
certificate policy, which has Kyverno look at every pod and workload that is created or updated.

Move to Deny in steps: run Audit, fix what the reports show, then switch. Deny rejects
`CREATE` and `UPDATE` of the matched resources, which includes renewals that touch a Certificate.

All policies set `failurePolicy: Ignore`, also the enforce profiles. If Kyverno cannot be reached,
the request goes through unchecked. I chose this because the default `Fail` made Kyverno's webhook
reject matched requests whenever Kyverno was unreachable, which I saw during a k0s restart when a
ConfigMap could not be updated. To fail closed, set `failurePolicy: Fail` in the policy you want.

## Service mesh and cluster mesh checks

These are opt-in, one file per check in `policy/kyverno/meshes/`, and always in Audit mode. Apply
the ones for what you run, or edit `policy/kyverno/meshes/kustomization.yaml` and apply the
directory. The background is in [service mesh mTLS](/guides/service-mesh) and
[encryption between nodes and clusters](/guides/node-and-cluster-encryption).

| Policy | Rule | Checks |
| --- | --- | --- |
| `pqc-istio-peerauthentication-mtls` | `PQC008` | `PeerAuthentication` with mode `PERMISSIVE` or `DISABLE`, also per port. |
| `pqc-istio-exclude-ports` | `PQC008` | `traffic.sidecar.istio.io` exclusion annotations on pods and pod templates. |
| `pqc-istio-gateway-hybrid-key-exchange` | `PQC009` | Istio `Gateway` servers capped below TLS 1.3, or with `ecdhCurves` and no hybrid group. |
| `pqc-istio-workload-key-rsa-min-size` | `PQC011` | Istio's mesh configuration leaves sidecars on RSA 2048 workload keys. |
| `pqc-istio-workload-key-ecdsa-p384-only` | `PQC011` | **Strict**, in `meshes/strict/`. Only ECDSA P-384 workload keys. Use it in place of the one above. |
| `pqc-linkerd-skip-ports` | `PQC008` | Linkerd `skip-inbound-ports` and `skip-outbound-ports` on pods, pod templates and namespaces. |
| `pqc-consul-mesh-hybrid-key-exchange` | `PQC009` | The Consul `Mesh` TLS settings do not select the hybrid group, per direction. |
| `pqc-consul-permissive-mtls` | `PQC008` | `ProxyDefaults` and `ServiceDefaults` with `mutualTLSMode: permissive`. |
| `pqc-consul-exclude-ports` | `PQC008` | Consul transparent proxy exclusion annotations. |
| `pqc-kuma-meshtls-permissive` | `PQC008` | Kuma `MeshTLS` with mode `Permissive`. |
| `pqc-kuma-meshtls-hybrid-key-exchange` | `PQC009` | Kuma `MeshTLS` with `tlsVersion.max` below `TLS13`. |
| `pqc-kuma-exclude-ports` | `PQC008` | `traffic.kuma.io` exclusion annotations. |
| `pqc-cilium-wireguard` | `PQC010` | WireGuard enabled in `cilium-config`. |
| `pqc-calico-wireguard` | `PQC010` | WireGuard enabled in a `FelixConfiguration`. |
| `pqc-submariner-vxlan` | `PQC008` | Submariner with the unencrypted `vxlan` cable driver. |

The policies on pods and workloads skip pods, ReplicaSets and Jobs that a controller owns, and
check the owner's template instead, so one Deployment gives one report. The mirror Pods of static
Pods name their Node as controller, have no other owner to check, and are kept. The Istio workload key
policies read `data.mesh` of the ConfigMap `istio` or `istio-<revision>` with a regular
expression, not a YAML parser. The CLI parses it.

## Platform, cloud, database and gateway checks

Also opt-in and in Audit mode, one file per check, in four directories. Each has a
`kustomization.yaml` that lists its files.

| Policy | Rule | Checks |
| --- | --- | --- |
| `platform/` `pqc-kubeadm-encryption-algorithm` | `PQC012` | kubeadm's `encryptionAlgorithm` is unset or `RSA-2048`. See [control plane keys](/guides/control-plane). |
| `platform/strict/` `pqc-kubeadm-encryption-algorithm-ecdsa-p384-only` | `PQC012` | **Strict.** Only `ECDSA-P384`. Use it in place of the one above. |
| `platform/` `pqc-kubelet-curve-preferences` | `PQC009` | kubeadm's kubelet configuration has a `tlsCurvePreferences` list without a hybrid group. |
| `platform/` `pqc-control-plane-curve-preferences` | `PQC009` | A `--tls-curve-preferences` flag without a hybrid group. |
| `platform/` `pqc-k0s-kubelet-curve-preferences` | `PQC009` | A k0s worker profile ConfigMap whose kubelet configuration has `tlsCurvePreferences` without a hybrid group. See [settings per distribution](/guides/distributions). |
| `platform/` `pqc-kube-apiserver-encryption-at-rest` | `PQC013` | `kube-apiserver` runs without `--encryption-provider-config`. See [Secrets at rest](/guides/secrets-at-rest). |
| `cloud/` `pqc-aws-alb-ssl-policy` | `PQC009` | An ALB Ingress with HTTPS and no security policy with PQ in its name. See [cloud load balancers](/guides/cloud-load-balancers). |
| `cloud/` `pqc-aws-nlb-ssl-policy` | `PQC009` | The same for a Service with an NLB TLS listener. |
| `cloud/` `pqc-aws-ingressclassparams-ssl-policy` | `PQC009` | An `IngressClassParams` with a classical `sslPolicy`. |
| `cloud/` `pqc-aws-gateway-ssl-policy` | `PQC009` | A `LoadBalancerConfiguration` listener with a classical `sslPolicy`. |
| `data/` `pqc-cnpg-ssl-groups` | `PQC009` | A CloudNativePG `Cluster` whose `ssl_groups` has no hybrid group. See [databases and message brokers](/guides/databases-and-brokers). |
| `data/` `pqc-strimzi-kafka-tls13` | `PQC009` | A Strimzi `Kafka` whose `ssl.enabled.protocols` leaves out TLS 1.3. |
| `data/` `pqc-rabbitmq-tls13` | `PQC009` | A `RabbitmqCluster` whose `ssl_options.versions` leave out TLS 1.3. |
| `gateways/` `pqc-envoy-gateway-backend-tls` | `PQC009` | Envoy Gateway `EnvoyProxy` `backendTLS` capped below TLS 1.3, or with curves and no hybrid group. See [backend TLS](/guides/backend-tls). |
| `gateways/` `pqc-envoy-gateway-client-tls` | `PQC009` | The same for `ClientTrafficPolicy` `tls`. |
| `gateways/` `pqc-traefik-tls-hybrid-key-exchange` | `PQC009` | Traefik `TLSOption` and `ServersTransport` capped below TLS 1.3, or curves without a hybrid group. |

The kubeadm and kubelet policies read the ConfigMaps `kubeadm-config` and `kubelet-config` in
`kube-system` with a regular expression, the k0s policy its `worker-config` ConfigMaps, and the
flag policies read only the `--flag=value` form that kubeadm, RKE2 and Talos write into their
static Pods. Managed clusters, K3s and k0s run the API server without a Pod. The CA bundles of webhooks and
aggregated APIs, the service account issuer keys and image signing keys are PEM or JSON Web Keys,
which these policies do not decode: the [`pqc-check` CLI](/guides/cli) checks them.

Kyverno's Helm chart leaves `kube-system` out of its admission webhooks and its resource filters.
With these defaults the platform policies are not evaluated at admission for objects in
`kube-system`. Only the background scan, which skips these filters, covers them there: it reported
`kubeadm-config` in my tests, but see above on how reliable the background scan was. To have them
evaluated at admission, install Kyverno with these Helm values, which I verified:

```yaml
config:
  resourceFiltersExcludeNamespaces: [kube-system]
  webhooks:
    namespaceSelector:
      matchExpressions: []
```

## How the policies decide

**Certificates.** `spec.privateKey.algorithm` defaults to `RSA` and `spec.privateKey.size` defaults to
`2048` for RSA and `256` for ECDSA. The CEL reads the fields with a default, so a Certificate with
no `privateKey` is flagged. See [certificate key choices](/guides/certificate-keys).

**Ingress and Gateway.** These are only checked when cert-manager would act on them. For an Ingress
that means a `cert-manager.io/issuer` or `cert-manager.io/cluster-issuer` annotation, or
`kubernetes.io/tls-acme: "true"`, and a `spec.tls` section. For a Gateway it means an issuer
annotation and a listener with `tls.certificateRefs`. A plain Ingress is left alone. The size
annotation is read as a string and only parsed when it is a number.

**Annotations that do nothing.** cert-manager's documentation does not describe reading
certificate annotations from an `HTTPRoute` or from controller specific resources, so a key
algorithm annotation there has no effect. These policies warn about any `cert-manager.io/`
annotation on them. Routes created by cert-manager's own HTTP-01 solver are skipped.

## What a single policy cannot do

A policy sees one resource. It cannot follow a reference from a Traefik `IngressRoute` or a Contour
`HTTPProxy` to the Secret and Certificate behind it, so it cannot tell you that route serves an RSA
2048 certificate. The [`pqc-check` CLI](/guides/cli) does that. Run both. The
[agent skill](/guides/agent-skill) can run these policies with the Kyverno CLI as a cross-check,
and install them through your GitOps repository or deploy scripts.

## Testing

The CEL in every policy is tested against the fixtures in `policy/tests/fixtures`, for both the
baseline and strict profiles, with Go:

```sh
make test-policy
```

This checks the logic and the CEL syntax with `cel-go`. It is not Kyverno itself. The repository
also has `kyverno-test.yaml` files for the Certificate policies:

```sh
kyverno test policy/tests
```

With Kyverno CLI 1.20.0, all 18 tests pass. Because the kustomizations also render the ClusterRoles
of `kyverno-rbac.yaml`, `kyverno apply` needs a file with only the policies, and with the ClusterRoles
in it the CLI loads none and reports no error. I also ran every fixture through `kyverno apply`
without a cluster. Those results match `cases.yaml`, except for Gateway API `Gateway`, Istio
`Gateway`, Consul `Mesh` and `ProxyDefaults`, `Pomerium` and AWS `IngressClassParams`. Without a
cluster the CLI guesses the resource names of these kinds wrongly (`gatewaies`, `meshs`,
`proxydefaultses`, `pomeriums`, `ingressclassparamses`), so it applies no policy to them. In a
real Kyverno every fixture is admitted or denied as `cases.yaml` says, for both profiles.

The Go tests read policy files that sit outside their module, so Go's test cache does not notice
edits. Always run them with `-count=1`, which `make test-policy` does.
