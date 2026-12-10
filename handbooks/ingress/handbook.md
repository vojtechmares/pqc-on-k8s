---
title: Ingress
topic: Any ingress controller
covers: Any controller that reads Ingress spec.tls, such as BunkerWeb, Voyager, GCE ingress or the Azure Application Gateway Ingress Controller
lead: >-
  Most ingress controllers take their certificates from the standard Ingress resource. This
  handbook covers what applies to all of them, when your controller has no handbook of its own.
rules: [PQC001, PQC002, PQC004, PQC005, PQC006]
guides: [hybrid-key-exchange, tls-settings, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, controller-matrix]
---

# Introduction

## The issue

Every controller that implements the Ingress API reads the TLS Secret named in `Ingress`
`spec.tls[].secretName`. That covers controllers without resources of their own, such as
BunkerWeb, a web application firewall that defines no custom resources, and the controllers that
the website reaches only through `Ingress`: Voyager, GCE ingress and the Azure Application
Gateway Ingress Controller among them.

Two things decide what a client gets. The **key exchange** is the controller's: it depends on the
TLS library it is built with and on any curve list you set, and the tools here cannot see either.
The **certificate key** is usually cert-manager's. When cert-manager creates the Certificate from
annotations on the Ingress and no key algorithm is set, it generates RSA 2048, and nothing in the
cluster tells you. The website tested this with cert-manager 1.21.3.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

## Decide where it is missing

If the test shows no hybrid group, check your controller's documentation for `X25519MLKEM768` and
the TLS library it is built with. OpenSSL 3.5 and later offer the hybrid group by default, and so
does Go's TLS since Go 1.24. Where you set curves yourself, put `X25519MLKEM768` first and keep a
classical group such as `X25519` after it. For traffic that must stay confidential for years, end
its TLS at a component that documents the group, see the other handbooks in this series.

## Tighten the TLS versions

Aim for TLS 1.3 if your clients allow it, otherwise TLS 1.2, and never TLS 1.0 or 1.1. Keep TLS 1.3
allowed in any case: the hybrid groups need it. For TLS 1.2, allow only ECDHE with an AEAD cipher,
and avoid static RSA key exchange, CBC modes, 3DES, RC4 and SHA-1.

## Fix the certificate keys

Set the key in the cert-manager annotations on the Ingress, or in the Certificate you reference.

::: {.include src="shared/certificate-keys.md"}
:::

## Keep it checked

`pqc-check` follows each Ingress to the Certificate behind its Secret. With `--inspect-secrets`
it reads the certificate itself, also where cert-manager is not the issuer, and flags SHA-1 and MD5
signatures. A reference it cannot resolve is reported as `PQC006`, never as fine.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
```
