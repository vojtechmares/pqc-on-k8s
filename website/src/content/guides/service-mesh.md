---
title: Service mesh mTLS and post-quantum key exchange
description: Which service meshes negotiate a hybrid post-quantum key exchange between proxies, how to require it, and the settings that let traffic skip mesh mTLS. Covers Istio, Linkerd, Consul, Kuma and Cilium.
section: Hardening
order: 5
---

## Why the mesh matters

A service mesh encrypts traffic between pods with mutual TLS. The same reasoning applies as at the
ingress: traffic recorded today can be decrypted later if its key exchange is broken, so traffic
that must stay confidential for years needs a hybrid key exchange such as `X25519MLKEM768`. Two
things decide whether a connection inside the mesh has one:

- **The key exchange the two proxies negotiate.** Hybrid groups need TLS 1.3, and both proxies
  must offer the same group.
- **Whether the traffic goes through the proxies at all.** Permissive modes and exclusion
  annotations let traffic pass in plaintext, and no key exchange protects that.

Workload certificates come third. They authenticate the connection while it is set up, see
[why key exchange comes first](/guides/migration-overview/#why-key-exchange-comes-first).

## Support per mesh

Checked in December 2026 against the latest release of each mesh. "By default" means the proxies
negotiate the hybrid group without any setting.

| Mesh | Mesh mTLS key exchange | Details |
| --- | --- | --- |
| [Linkerd](https://linkerd.io/2-edge/features/automatic-mtls/) | Hybrid by default since 2.19 | The documentation lists "Key exchange via hybrid ML-KEM-768 + X25519" and TLS 1.3 for all traffic between meshed pods. The [2.19 announcement](https://linkerd.io/2025/10/31/announcing-linkerd-2.19/) says it is used by default. Nothing to set. |
| Istio, sidecar mode | Hybrid by default from 1.32, per the source code | Istio 1.32 proxies are built on Envoy 1.40.3, and Envoy 1.40.0 [added `X25519MLKEM768` to the default curves](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0) of both clients and servers. Istio sets no curves for mesh mTLS, its reference says ["Mesh mTLS does not respect ECDH curves"](https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/), so the Envoy default applies. Istio's documentation does not state this. Istio 1.31 is built on Envoy 1.39, whose defaults are classical. |
| Istio, ambient mode | Opt-in | ztunnel uses `X25519MLKEM768` with `COMPLIANCE_POLICY=pqc`, see below. I found no statement that it does so by default. |
| [Consul](https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum) | Opt-in, Consul 2.1 and later | With `tlsMinVersion: TLSv1_3` for incoming and outgoing mesh TLS, an empty curve list "automatically selects `["X25519MLKEM768", "X25519"]`". It needs an Envoy that knows the group, such as the one in Consul Dataplane. |
| Kuma and Kong Mesh | Not confirmed | Kuma 3.0.1 [moved to Envoy 1.39.6](https://github.com/kumahq/kuma/releases/tag/v3.0.1), whose default curves are `X25519` and `P-256`, and `MeshTLS` has no curve setting. I found no Kuma documentation on post-quantum key exchange. Kong Mesh is built on Kuma, so check the Envoy version of your release. |
| Cilium | Not a mesh mTLS | Cilium's [mutual authentication](https://docs.cilium.io/en/stable/network/servicemesh/mutual-authentication/mutual-authentication/) is beta and does not encrypt, it relies on WireGuard or IPsec. See [encryption between nodes and clusters](/guides/node-and-cluster-encryption/). Cilium 1.20.5 ships Envoy 1.39.6 for L7 policy, Ingress and Gateway API, so its defaults are classical. |

"Per the source code" is my reading of Istio's `pilot` code and the `istio/proxy` build files at
1.32.1, not a documented promise. Verify it on your mesh before you rely on it.

### Istio: require the hybrid key exchange

Istio 1.27 [added a `pqc` value](https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/)
to the `COMPLIANCE_POLICY` environment variable. It "enforces TLS `v1.3`" and the "post-quantum-safe
key exchange `X25519MLKEM768`", for mTLS between proxies, for TLS at gateways and for istiod's xDS
server. Set it on istiod, and on ztunnel in ambient mode. With the Helm charts:

```sh
helm upgrade istiod istio/istiod -n istio-system --reuse-values \
  --set env.COMPLIANCE_POLICY=pqc
helm upgrade ztunnel istio/ztunnel -n istio-system --reuse-values \
  --set env.COMPLIANCE_POLICY=pqc
```

It allows no fallback, so every proxy and every TLS client of your gateways must support the
group. The variable's help text says "This policy is experimental." In sidecar mode on Istio 1.32
the default already offers the group, so this is about refusing everything else.

For TLS that is not mesh mTLS, `meshConfig.tlsDefaults.ecdhCurves` sets the curve list, and from
Istio 1.32 each `Gateway` server has an `ecdhCurves` field. Either replaces the Envoy default, so
put `X25519MLKEM768` first or leave them unset. See
[hybrid key exchange on your ingress](/guides/hybrid-key-exchange/#istio-ingress-gateway).

### Consul: turn it on

```yaml
apiVersion: consul.hashicorp.com/v1alpha1
kind: Mesh
metadata:
  name: mesh
spec:
  tls:
    incoming:
      tlsMinVersion: TLSv1_3
      tlsMaxVersion: TLSv1_3
      ecdhCurves: ["X25519MLKEM768", "X25519"]
    outgoing:
      tlsMinVersion: TLSv1_3
      tlsMaxVersion: TLSv1_3
      ecdhCurves: ["X25519MLKEM768", "X25519"]
```

This follows Consul's guide, which says to "Set the incoming and outgoing minimum and maximum
versions to TLS 1.3", because "Consul does not automatically raise an unspecified maximum version;
Envoy's upstream maximum can otherwise default to TLS 1.2." With a minimum of TLS 1.3 an empty
curve list selects the same two groups, and "Setting only the maximum to TLS 1.3 does not trigger
this default." To keep TLS 1.2 clients working, leave the minimum at TLS 1.2, list the curves
yourself and set `tlsMaxVersion: TLSv1_3`. Consul then requires `P-256` in the outgoing list.

## Traffic that skips mesh mTLS

Each mesh has settings that let traffic in or out without its proxy, or without mTLS. They are
legitimate during a migration and for traffic that is already encrypted, but they are easy to
leave behind.

| Mesh | Setting | Effect |
| --- | --- | --- |
| Istio | `PeerAuthentication` with `mtls.mode` `PERMISSIVE` or `DISABLE`, also per port in `portLevelMtls` | The workloads accept plaintext. Istio treats an unset mode as `PERMISSIVE`, so add a `STRICT` policy in the root namespace. |
| Istio | Pod annotations `traffic.sidecar.istio.io/excludeInboundPorts`, `excludeOutboundPorts`, `excludeOutboundIPRanges` | That traffic does not pass the sidecar. |
| Linkerd | Annotations `config.linkerd.io/skip-inbound-ports` and `skip-outbound-ports`, on the pod or the namespace | That traffic does not pass the proxy. `opaque-ports` is different, it stays in mTLS. |
| Linkerd | The default inbound policy, `all-unauthenticated` | Pods also accept connections from clients outside the mesh, in plaintext. Set `config.linkerd.io/default-inbound-policy` to `all-authenticated` where you can. |
| Consul | `mutualTLSMode: permissive` in `ProxyDefaults` or `ServiceDefaults` | The sidecar also accepts traffic without mTLS. The Mesh setting `allowEnablingPermissiveMutualTLS` controls whether it can be set at all. |
| Consul | Annotations `consul.hashicorp.com/transparent-proxy-exclude-inbound-ports`, `-exclude-outbound-ports`, `-exclude-outbound-cidrs` | That traffic is not redirected to the sidecar. |
| Kuma, Kong Mesh | `MeshTLS` with `mode: Permissive` | The data plane proxies accept plaintext as well. |
| Kuma, Kong Mesh | Annotations `traffic.kuma.io/exclude-inbound-ports`, `exclude-outbound-ports`, `exclude-inbound-ips`, `exclude-outbound-ips` | That traffic is not redirected to the proxy. |

A TLS version cap has the same result for the key exchange, if not for encryption: Istio
`Gateway` servers with `maxProtocolVersion` below `TLSV1_3`, Consul `tlsMaxVersion` below
`TLSv1_3`, and Kuma `MeshTLS` with `tlsVersion.max` below `TLS13` all rule out the hybrid group.

## Workload certificates

These are signature keys, so they are hygiene and preparation, not a post-quantum fix. The
defaults differ a lot between meshes:

- **Istio.** Sidecars create RSA certificates by default. Set `ECC_SIGNATURE_ALGORITHM: ECDSA`
  in `meshConfig.defaultConfig.proxyMetadata`, and `ECC_CURVE: P384` for the strict profile.
  Without a plugged-in CA, istiod generates a self-signed CA "using RSA 2048", per
  [Istio's documentation](https://istio.io/latest/docs/ops/configuration/traffic-management/manage-mesh-certificates/).
  A plugged-in CA lives in the `cacerts` Secret.
- **Linkerd.** "All certificates must use the ECDSA P-256 algorithm", per its
  [certificate guide](https://linkerd.io/2-edge/tasks/generate-certificates/). The strict
  profile cannot be met, so the tools here do not check Linkerd's certificates.
- **Consul.** Leaf certificate keys are always EC P-256, whatever the CA uses.
- **Kuma.** Kuma 3.0 sets up workload identity with `MeshIdentity` and `MeshTrust`. I found no
  documented key type for its bundled CA, so check what yours generates.

## Several clusters

- **Istio.** An east-west gateway in `AUTO_PASSTHROUGH` mode routes by SNI without ending the
  mTLS session, so the key exchange is the one between the two workloads' proxies. Istio warns
  that Layer 7 load balancers in front of it end TLS and break this.
- **Linkerd.** The multicluster gateway is a pod with only the Linkerd proxy, and flat mode
  connects proxies directly, so traffic between clusters uses the same mTLS. All clusters need a
  shared trust anchor.
- **Consul and Kuma.** Not covered here yet. Check whether your gateways end mTLS between
  clusters, because the key exchange on each hop is then separate.

Cluster meshes built into the network layer, such as Cilium Cluster Mesh and Submariner, are in
[encryption between nodes and clusters](/guides/node-and-cluster-encryption/).

## Verify

Mesh mTLS needs a workload certificate, so a plain `openssl s_client` from outside does not show
what two proxies negotiate.

- **Linkerd** exports the configured key exchange groups in the `tls_kx_groups` label of its
  `rustls_info` metric, see the [proxy metrics reference](https://linkerd.io/2-edge/reference/proxy-metrics/).
  That is the configuration, not a per-connection result.
- **Consul** documents an `openssl s_client` check with a client certificate in its
  [post-quantum guide](https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum),
  and warns that "TLS 1.3 alone does not prove hybrid negotiation".
- **Istio** gateways can be checked from outside like any ingress, see
  [verify what you actually serve](/guides/hybrid-key-exchange/#verify-what-you-actually-serve).

## What the tools here check

[`pqc-check`](/guides/cli/) and the opt-in [Kyverno policies](/guides/kyverno-policies/) in
`policy/kyverno/meshes/` cover the settings on this page:

| Rule | Checks |
| --- | --- |
| `PQC008` | Permissive or disabled mTLS in Istio `PeerAuthentication`, Consul `ProxyDefaults` and `ServiceDefaults`, Kuma `MeshTLS`, and the exclusion annotations of Istio, Linkerd, Consul and Kuma on pods, workloads and, for Linkerd, namespaces. |
| `PQC009` | Settings that rule out the hybrid key exchange: Istio `Gateway` servers and `meshConfig.tlsDefaults`, the Consul `Mesh` TLS settings, and Kuma `MeshTLS` TLS versions. |
| `PQC011` | The workload key settings in Istio's mesh configuration, `ECC_SIGNATURE_ALGORITHM`, `ECC_CURVE` and `WORKLOAD_RSA_KEY_SIZE`. |
| `PQC004` | With `--inspect-secrets`, the CA certificate in Istio's `cacerts` and `istio-ca-secret` Secrets, and the Secrets that `DestinationRule` resources reference. |

Neither tool can see that a mesh is missing a default `STRICT` policy, or what a pod's
`proxy.istio.io/config` annotation overrides. Treat a clean report as "nothing obviously wrong",
not as proof.

## Related

- [Encryption between nodes and clusters](/guides/node-and-cluster-encryption/)
- [Pod certificates](/guides/pod-certificates/)
- [Hybrid key exchange on your ingress](/guides/hybrid-key-exchange/)
