---
title: Gateway API
topic: Any conformant Gateway API implementation
covers: Gateway, ListenerSet, HTTPRoute, GRPCRoute and BackendTLSPolicy, for agentgateway, kgateway, Airlock, Gravitee, Portus, Turna and others
lead: >-
  Every Gateway API implementation keeps its listener certificates in the same place, and none of
  the TLS settings that matter for post-quantum key exchange are portable. This handbook covers what
  applies to all of them.
rules: [PQC001, PQC002, PQC003, PQC004]
guides: [hybrid-key-exchange, backend-tls, tls-settings, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [backend-tls, controller-matrix]
---

# Introduction

## The issue

The website names a Gateway API implementation only if the
[implementations page](https://gateway-api.sigs.k8s.io/docs/implementations/list/#conformant)
lists it as Conformant. Several have handbooks of their own in this series. This one is for the
rest, such as agentgateway, kgateway, Airlock Microgateway, the Gravitee Kubernetes Operator,
Portus, Turna and Bohdaq's rust-web-server, whose own custom resources were not checked.

What they share is where the certificate lives: Gateway `spec.listeners[].tls.certificateRefs`,
which may name another namespace. cert-manager fills those Secrets from annotations on the
`Gateway`, and without a key setting it generates RSA 2048. On an `HTTPRoute` the same annotations
do nothing. The website tested this with cert-manager 1.21.3.

What they do not share is the key exchange. A listener's
[`tls.options`](https://gateway-api.sigs.k8s.io/guides/tls/) is for "implementation-specific
features", so there is no portable setting for TLS versions or curves, and `BackendTLSPolicy` has
no field for them either. Support for `X25519MLKEM768` is each implementation's own.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

## Decide where it is missing

If the test shows no hybrid group, look in your implementation's own policy resources and
documentation for its TLS settings and for `X25519MLKEM768`. Where you can set curves, put the
hybrid group first and keep a classical one after it, and keep TLS 1.3 allowed. The connection to
a backend has its own key exchange: test it the same way where it crosses a network you do not
trust.

## Fix the certificate keys

Set the key in the cert-manager annotations on the `Gateway`, or in the Certificate whose Secret a
listener references.

::: {.include src="shared/certificate-keys.md"}
:::

`ListenerSet` support is alpha in cert-manager 1.20 and needs Gateway API v1.5 or newer, with the
Helm values `config.gatewayAPI.enableListenerSet: true` and `config.featureGates.ListenerSets:
true`. Without them cert-manager ignores annotations on a `ListenerSet`, while the checks still
report them.

## Keep it checked

`pqc-check` follows listener Secrets back to their Certificates, also across namespaces. A
`certificateRefs` entry that names an implementation-specific kind instead of a Secret is skipped,
so that listener is not checked.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies and the HTTPRoute warning, Audit mode
```
