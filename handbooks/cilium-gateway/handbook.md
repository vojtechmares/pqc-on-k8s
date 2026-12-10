---
title: Cilium Ingress and Gateway API
topic: Gateway API implementation and ingress controller
covers: Cilium's Ingress and Gateway API, and TLS in CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy
lead: >-
  Cilium's Ingress and Gateway API run on an Envoy whose default curves are classical, and no Cilium
  setting for the hybrid group was found. Know where that leaves your traffic, and fix the keys behind
  your listeners and policies.
rules: [PQC001, PQC002, PQC003, PQC004]
guides: [hybrid-key-exchange, node-and-cluster-encryption, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, controller-matrix]
---

# Introduction

## The issue

Cilium implements `Ingress` and is a conformant Gateway API implementation. The 2025 CNCF annual
survey puts production use of Cilium, as a project, at about 29%. For Ingress and Gateway API,
Cilium 1.20.5 ships Envoy 1.39.6, whose default curves are `X25519` and `P-256`. No Cilium
setting or documentation for the hybrid group was found, so TLS that ends at a Cilium gateway gets
a classical key exchange.
[Envoy 1.40.0](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0) added
`X25519MLKEM768` to Envoy's defaults.

Certificates come from `Ingress` `spec.tls`, Gateway `certificateRefs`, and the
`terminatingTLS.secret` of the `toPorts[]` rules in `CiliumNetworkPolicy` and
`CiliumClusterwideNetworkPolicy`. cert-manager does not read annotations on those policies, and a
Certificate without a `privateKey` gets RSA 2048. Encryption between nodes, WireGuard or IPsec, is
a separate question with its own handbook.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Know what it negotiates

Test each gateway. On Cilium 1.20.5, expect a classical group.

::: {.include src="shared/verify-tls.md"}
:::

## Decide where it is missing

For traffic that must stay confidential for years, end its TLS at a component that documents
`X25519MLKEM768`, such as a service mesh or a gateway from the other handbooks in this series, or
use TLS 1.3 with the hybrid group in the application itself. Check the Envoy version of each new
Cilium release: Envoy's defaults gained the group in 1.40.0.

## Fix the certificate keys

Set the key in the cert-manager annotations on the `Ingress` or `Gateway`, or in the Certificate
behind a `terminatingTLS` Secret. The Secret's namespace is optional there. `originatingTLS` is
the client side and is not followed, and Cilium's Gateway API class configuration,
`CiliumGatewayClassConfig`, has no TLS Secret field.

::: {.include src="shared/certificate-keys.md"}
:::

## Keep it checked

`pqc-check` follows `Ingress`, `Gateway` and `terminatingTLS` Secrets, in `spec` and `specs[]`,
back to their Certificates, and warns about cert-manager annotations on Cilium's policies. With
`--inspect-secrets` it reads `tls.crt`, so a custom item name in `certificate` or `privateKey` is
not honoured.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/cilium-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
