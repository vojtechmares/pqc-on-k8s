---
title: Kyverno policies
description: Kyverno policies that flag weak cert-manager keys on Certificates, Ingresses and Gateways, with a strict ECDSA P-384 profile, checks for annotations that cert-manager ignores, and opt-in checks for service meshes and cluster meshes.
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
| `pqc-pod-certificate-ecdsa-p384-only` | `PQC011` | **Strict.** `podCertificate` volumes in pods and workloads must use `ECDSAP384`. See [pod certificates](/guides/pod-certificates/). |

The rule IDs match the [`pqc-check` CLI](/guides/cli/), so findings from both tools line up.

## Requirements

- **Kyverno 1.20 or newer.** Kyverno 1.20.0 is the latest release I checked, and it serves
  `ValidatingPolicy` as `policies.kyverno.io/v1`. On Kyverno 1.19 the same API was served as
  `v1beta1`, so change the `apiVersion` line there. I did not test that.
- cert-manager 1.x. ListenerSet support needs cert-manager 1.20 and is alpha.

## Install

Everything runs in **Audit** mode by default, so nothing is blocked while you look at the
reports:

```sh
# baseline profile, Audit mode
kubectl apply -k policy/kyverno

# add the controller specific warnings, only for the controllers you run
kubectl apply -f policy/kyverno/controllers/traefik-annotations-no-effect.yaml

# add the mesh checks, only for the meshes you run
kubectl apply -f policy/kyverno/meshes/istio-peerauthentication-mtls.yaml
```

Look at what would be flagged:

```sh
kubectl get policyreport,clusterpolicyreport -A | grep -i pqc
```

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

## Service mesh and cluster mesh checks

These are opt-in, one file per check in `policy/kyverno/meshes/`, and always in Audit mode. Apply
the ones for what you run, or edit `policy/kyverno/meshes/kustomization.yaml` and apply the
directory. The background is in [service mesh mTLS](/guides/service-mesh/) and
[encryption between nodes and clusters](/guides/node-and-cluster-encryption/).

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
check the owner's template instead, so one Deployment gives one report. The Istio workload key
policies read `data.mesh` of the ConfigMap `istio` or `istio-<revision>` with a regular
expression, not a YAML parser. The CLI parses it.

## How the policies decide

**Certificates.** `spec.privateKey.algorithm` defaults to `RSA` and `spec.privateKey.size` defaults to
`2048` for RSA and `256` for ECDSA. The CEL reads the fields with a default, so a Certificate with
no `privateKey` is flagged. See [certificate key choices](/guides/certificate-keys/).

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
2048 certificate. The [`pqc-check` CLI](/guides/cli/) does that. Run both.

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

> Those Kyverno CLI test files were written for Kyverno CLI 1.20 but have **not been run yet**. If
> `kyverno test` rejects them, the Go tests above still cover the logic. Please report what breaks.

The Go tests read policy files that sit outside their module, so Go's test cache does not notice
edits. Always run them with `-count=1`, which `make test-policy` does.
