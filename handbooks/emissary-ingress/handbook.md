---
title: Emissary-ingress
topic: Ingress controller
covers: Emissary-ingress with Host and TLSContext, and the Envoy it runs
lead: >-
  Emissary-ingress runs Envoy, whose defaults gained the hybrid group in Envoy 1.40. Check the
  Envoy in your release, test what you serve, and fix the keys behind your Hosts and TLSContexts.
rules: [PQC001, PQC003, PQC004, PQC006]
guides: [hybrid-key-exchange, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, controller-matrix]
---

# Introduction

## The issue

Emissary-ingress, formerly Ambassador, runs Envoy, so its key exchange is Envoy's.
[Envoy 1.40.0](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0) added
`X25519MLKEM768` to its default curves, and earlier versions default to classical ones. No
Emissary documentation on post-quantum key exchange was found.

Its certificates come from two resources: a `Host` names its Secret in `spec.tlsSecret.name`, and
a `TLSContext` in `spec.secret`. A `TLSContext` does not say in which namespace that Secret lives.
cert-manager does not read annotations on either resource, so a key size set there does nothing,
and a Certificate without a `privateKey` gets RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Check the Envoy, then test

Check which Envoy your Emissary release ships. A hybrid key exchange by
default needs Envoy 1.40.0 or later. Whatever you find, test the endpoint itself.

::: {.include src="shared/verify-tls.md"}
:::

If it shows no hybrid group and the traffic must stay confidential for years, end its TLS at a
component that documents `X25519MLKEM768`.

## Fix the certificate keys

Create a `Certificate` with the key you want and name its Secret in the `Host` or `TLSContext`.
`spec.ca_secret` in a `TLSContext` is a CA and is not followed.

::: {.include src="shared/certificate-keys.md"}
:::

## Keep it checked

`pqc-check` follows `Host` and `TLSContext` Secrets to their Certificates. For a `TLSContext` it
looks in its namespace first, then for a unique Certificate for that Secret name anywhere: two matches are
reported as unresolved, `PQC006`.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/emissary-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
