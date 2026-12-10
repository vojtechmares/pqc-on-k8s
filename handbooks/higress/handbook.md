---
title: Higress
topic: Ingress controller and Gateway API
covers: Higress with Ingress and Gateway API, and the higress-https ConfigMap
lead: >-
  Whether Higress offers hybrid post-quantum key exchange is not confirmed. Test what it serves, fix
  the keys of the certificates cert-manager issues for it, and check the ones Higress manages itself.
rules: [PQC001, PQC002, PQC003, PQC004]
guides: [hybrid-key-exchange, certificate-keys, controller-matrix, cli]
listed-on: [controller-matrix]
---

# Introduction

## The issue

Higress serves `Ingress` resources and is a conformant Gateway API implementation, for the HTTP
profile. Its three custom resources, `WasmPlugin`, `Http2Rpc` and `McpBridge`, have no TLS
certificate field, so its certificates come from `Ingress` `spec.tls` and Gateway
`certificateRefs`, or from certificates Higress manages itself in the `higress-https` ConfigMap.

The website's guides do not cover Higress's key exchange, so whether it negotiates a hybrid one is
not confirmed. That is not the same as not supported, so test your version.

cert-manager creates the certificates for an Ingress or Gateway from annotations, and without a
key setting it generates RSA 2048. An annotation on an `HTTPRoute` does nothing. The website tested
this with cert-manager 1.21.3.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

## Decide where it is missing

If the test shows no hybrid group, check Higress's documentation for your version again, as
support may have arrived since. For traffic that must stay confidential for years, end its TLS at
a component that documents `X25519MLKEM768`, see the other handbooks in this series. Keep TLS 1.3
allowed, as the hybrid groups need it.

## Fix the certificate keys

Set the key in the Certificate, or in the cert-manager annotations on the `Ingress` or `Gateway`.

::: {.include src="shared/certificate-keys.md"}
:::

## Check what the tools cannot

The certificates configured in the `higress-https` ConfigMap are not followed by `pqc-check`.
Check the key of each one it uses yourself, for example with `openssl x509 -noout -text` on the
certificate.

## Keep it checked

`pqc-check` follows `Ingress` and `Gateway` Secrets back to their Certificates, and warns about
cert-manager annotations on an `HTTPRoute`:

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies and the HTTPRoute warning, Audit mode
```
