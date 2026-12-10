---
title: Kuma and Kong Mesh
topic: Service mesh
covers: Kuma and Kong Mesh, MeshTLS, exclusion annotations, MeshIdentity and MeshTrust
lead: >-
  Kuma's mesh mTLS runs on an Envoy whose default curves are classical, and MeshTLS has no curve
  setting. Know what that leaves you, keep TLS 1.3 possible, and close the plaintext paths.
rules: [PQC008, PQC009]
guides: [service-mesh, hybrid-key-exchange, node-and-cluster-encryption, kyverno-policies, cli]
listed-on: [service-mesh]
---

# Introduction

## The issue

Kuma 3.0.1 [moved to Envoy 1.39.6](https://github.com/kumahq/kuma/releases/tag/v3.0.1), whose
default curves are `X25519` and `P-256`, and `MeshTLS` has no curve setting. No Kuma documentation
on post-quantum key exchange was found, so a hybrid key exchange in the mesh is not confirmed.
[Envoy 1.40.0](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0) added
`X25519MLKEM768` to Envoy's defaults. Kong Mesh is built on Kuma, so check the Envoy version of
your release.

Two settings make it worse. `MeshTLS` with `mode: Permissive` lets the data plane proxies accept
plaintext, and the exclusion annotations send traffic past the proxy. A `tlsVersion.max` below
`TLS13` in `MeshTLS` rules the hybrid group out even once Envoy offers it.

Kuma 3.0 sets up workload identity with `MeshIdentity` and `MeshTrust`. No documented key type was
found for its bundled CA.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Track the Envoy version

Check which Envoy each Kuma or Kong Mesh release ships. Kuma 3.0.1's Envoy offers only classical
curves by default. Envoy's defaults gained the hybrid group in 1.40.0, but whether Kuma then
negotiates it in the mesh is not confirmed, so test each release.

## Keep TLS 1.3 possible

Do not cap `MeshTLS` `tlsVersion.max` below `TLS13`. The hybrid groups need TLS 1.3, and the cap
would keep them out after an upgrade.

## Close the plaintext paths

Move `MeshTLS` from `mode: Permissive` to strict mTLS once every client is in the mesh. Review the
annotations `traffic.kuma.io/exclude-inbound-ports`, `exclude-outbound-ports`,
`exclude-inbound-ips` and `exclude-outbound-ips`: that traffic is not redirected to the proxy.

## Protect long-lived data now

For traffic that must stay confidential for years, add a hybrid key exchange on top, end to end:
TLS 1.3 with `X25519MLKEM768` in the application, until the mesh offers it.

## Check the CA key

Check which key type your `MeshIdentity` CA generates, as it is not documented. RSA 2048 is flagged
by the baseline profile, and the strict profile accepts only ECDSA P-384.

## Keep it checked

The checks report `PQC008` for permissive `MeshTLS` and the exclusion annotations, and `PQC009`
for a `tlsVersion.max` below `TLS13`. Multi-zone setups are not covered.

```sh
pqc-check                           # read-only, the current context
kubectl apply -f policy/kyverno/meshes/kuma-meshtls-permissive.yaml
kubectl apply -f policy/kyverno/meshes/kuma-meshtls-hybrid-key-exchange.yaml
kubectl apply -f policy/kyverno/meshes/kuma-exclude-ports.yaml
kubectl apply -f policy/kyverno/meshes/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
