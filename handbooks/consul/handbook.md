---
title: Consul
topic: Service mesh
covers: Consul service mesh on Kubernetes, the Mesh TLS settings, permissive mTLS, exclusion annotations and leaf certificates
lead: >-
  Consul 2.1 and later can negotiate a hybrid post-quantum key exchange in the mesh, but only once
  you set TLS 1.3 in both directions. Turn it on, close the plaintext paths, and verify.
rules: [PQC008, PQC009]
guides: [service-mesh, hybrid-key-exchange, node-and-cluster-encryption, kyverno-policies, cli]
listed-on: [service-mesh]
---

# Introduction

## The issue

Consul's [post-quantum guide](https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum)
covers Consul 2.1 and later: with `tlsMinVersion: TLSv1_3` for incoming and outgoing mesh TLS, an
empty curve list "automatically selects `["X25519MLKEM768", "X25519"]`". It needs an Envoy that
knows the group, such as the one in Consul Dataplane. Without those settings, the mesh does not
select the hybrid group, so it is opt-in.

The guide also warns that "Consul does not automatically raise an unspecified maximum version;
Envoy's upstream maximum can otherwise default to TLS 1.2", and that "Setting only the maximum to
TLS 1.3 does not trigger this default." A `tlsMaxVersion` below `TLSv1_3` rules the group out.

Permissive mTLS and exclusion annotations let traffic pass without mTLS, where no key exchange
protects it. Leaf certificate keys are always EC P-256, whatever the CA uses.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Turn it on

Set TLS 1.3 as the minimum and the maximum in both directions, as Consul's guide says:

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

To keep TLS 1.2 clients working, leave the minimum at TLS 1.2, list the curves yourself and set
`tlsMaxVersion: TLSv1_3`. Consul then requires `P-256` in the outgoing list.

## Close the plaintext paths

Remove `mutualTLSMode: permissive` from `ProxyDefaults` and `ServiceDefaults`. The `Mesh` setting
`allowEnablingPermissiveMutualTLS` controls whether it can be set at all. Review the annotations
`consul.hashicorp.com/transparent-proxy-exclude-inbound-ports`, `-exclude-outbound-ports` and
`-exclude-outbound-cidrs`: that traffic is not redirected to the sidecar.

## Verify

Mesh mTLS needs a client certificate, so a plain `openssl s_client` from outside does not show
what two proxies negotiate. Consul's guide documents an `openssl s_client` check with a client
certificate, and warns that "TLS 1.3 alone does not prove hybrid negotiation".

## Mind several clusters

Cluster peering is not covered by the website yet. Check whether your gateways end mTLS between
clusters, because the key exchange on each hop is then separate.

## Keep it checked

The checks report `PQC009` when the `Mesh` TLS settings do not select the hybrid group, per
direction, and `PQC008` for permissive modes and exclusion annotations:

```sh
pqc-check                           # read-only, the current context
kubectl apply -f policy/kyverno/meshes/consul-mesh-hybrid-key-exchange.yaml
kubectl apply -f policy/kyverno/meshes/consul-permissive-mtls.yaml
kubectl apply -f policy/kyverno/meshes/consul-exclude-ports.yaml
kubectl apply -f policy/kyverno/meshes/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
