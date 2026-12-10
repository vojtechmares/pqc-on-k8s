---
title: Kong
topic: Ingress controller and Gateway API
covers: The Kong Ingress Controller with Ingress and TCPIngress, Kong Operator for Gateway API, and kong.conf
lead: >-
  Kong OSS 3.9.5 pins an OpenSSL without ML-KEM, and no Kong documentation on post-quantum key
  exchange was found. Tighten what Kong lets you set, test what you serve, and fix the certificate
  keys.
rules: [PQC001, PQC002, PQC003, PQC004]
guides: [hybrid-key-exchange, tls-settings, backend-tls, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, tls-settings, backend-tls, controller-matrix]
---

# Introduction

## The issue

Kong reaches Kubernetes in two ways: the Kong Ingress Controller, which serves `Ingress` and the
deprecated `TCPIngress`, and Kong Operator, a conformant Gateway API implementation.

The key exchange is OpenSSL's. Kong OSS 3.9.5 pins
[OpenSSL 3.2.3](https://github.com/Kong/kong/blob/3.9.5/.requirements), which has no ML-KEM, and
no Kong documentation on post-quantum key exchange was found while the website's guides were
written. Check the Kong version you run, as later releases may differ.

Kong's own settings are its TLS versions and cipher suites. cert-manager reads its annotations on
`Ingress` and `Gateway` resources, not on a `TCPIngress`, and a Certificate without a `privateKey`
gets RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Test the key exchange

Nothing in the cluster shows which OpenSSL your Kong image is built with, so start here:

::: {.include src="shared/verify-tls.md"}
:::

If the test shows no hybrid group and the traffic must stay confidential for years, end its TLS
at a component that documents `X25519MLKEM768`, see the other handbooks in this series.

## Tighten the TLS settings

Kong's [configuration reference](https://developer.konghq.com/gateway/configuration/) has
`ssl_protocols`, `TLSv1.2 TLSv1.3` by default, and `ssl_cipher_suite`, one of `modern`,
`intermediate`, `old`, `fips` or `custom`, `intermediate` by default. Kong
[reads each setting](https://developer.konghq.com/gateway/manage-kong-conf/) from an environment
variable with a `KONG_` prefix:

```yaml
env:
  - name: KONG_SSL_CIPHER_SUITE
    value: modern
```

Keep TLS 1.3 in `ssl_protocols`: the hybrid groups need it.

## Fix the certificate keys

For an `Ingress` or a Gateway API `Gateway`, set the key in the Certificate or the cert-manager
annotations. For a `TCPIngress`, create a `Certificate` and name its Secret in
`spec.tls[].secretName`. `KongCertificate` is not covered by the tools, as its Secret reference
was not confirmed.

::: {.include src="shared/certificate-keys.md"}
:::

## Keep it checked

`pqc-check` follows `Ingress`, `Gateway` and `TCPIngress` Secrets back to their Certificates and
warns about cert-manager annotations on a `TCPIngress`:

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/kong-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
