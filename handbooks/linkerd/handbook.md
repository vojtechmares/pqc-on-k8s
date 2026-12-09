---
title: Linkerd
topic: Service mesh
covers: Linkerd mesh mTLS, skip-ports annotations, the default inbound policy, certificates and multicluster
lead: >-
  Linkerd has used a hybrid post-quantum key exchange between meshed pods by default since 2.19.
  There is nothing to switch on: the work is making sure your traffic actually goes through the
  proxies.
rules: [PQC008]
guides: [service-mesh, node-and-cluster-encryption, hybrid-key-exchange, kyverno-policies, cli]
listed-on: [service-mesh]
---

# Introduction

## The issue

Linkerd's [mTLS documentation](https://linkerd.io/2-edge/features/automatic-mtls/) lists "Key
exchange via hybrid ML-KEM-768 + X25519" and TLS 1.3 for all traffic between meshed pods, and the
[2.19 announcement](https://linkerd.io/2025/10/31/announcing-linkerd-2.19/) says it is used by
default. Of the meshes the website covers, it is the only one that documents the hybrid key exchange as
its default.

What is left are the paths around it. Annotations can send traffic past the proxy, and the default
inbound policy, `all-unauthenticated`, lets pods accept connections from clients outside the mesh,
in plaintext. No key exchange protects that traffic, however good the mesh's is.

Linkerd's certificates are a fixed choice: "All certificates must use the ECDSA P-256 algorithm",
per its [certificate guide](https://linkerd.io/2-edge/tasks/generate-certificates/). The strict
profile, which accepts only P-384, cannot be met, so the tools here do not check Linkerd's
certificates.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Run 2.19 or later

Upgrade meshes older than 2.19, then leave the key exchange alone: it is on by default.

## Remove the skip annotations

`config.linkerd.io/skip-inbound-ports` and `config.linkerd.io/skip-outbound-ports`, on a pod or a
namespace, send that traffic past the proxy. Remove them where the traffic is not already
encrypted. `config.linkerd.io/opaque-ports` is different: that traffic stays in mTLS.

## Authenticate inbound traffic

Set the default inbound policy to `all-authenticated` where you can, so pods accept only meshed,
mTLS clients:

```yaml
metadata:
  annotations:
    config.linkerd.io/default-inbound-policy: all-authenticated
```

Roll it out namespace by namespace: anything that still calls those pods from outside the mesh is
refused.

## Keep several clusters in the mesh

The multicluster gateway is a pod with only the Linkerd proxy, and flat mode connects proxies
directly, so traffic between clusters uses the same mTLS. All clusters need a shared trust anchor.

## Verify

Linkerd exports the configured key exchange groups in the `tls_kx_groups` label of its
`rustls_info` metric, see the [proxy metrics reference](https://linkerd.io/2-edge/reference/proxy-metrics/).
That shows the configuration, not the result of each connection.

## Keep it checked

`pqc-check` and the opt-in Kyverno policy report `PQC008` for the skip annotations on pods, pod
templates and namespaces. The default inbound policy `all-unauthenticated` is not reported, so
check it yourself.

```sh
pqc-check                           # read-only, the current context
kubectl apply -f policy/kyverno/meshes/linkerd-skip-ports.yaml
```
