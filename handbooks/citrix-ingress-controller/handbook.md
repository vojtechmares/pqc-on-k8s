---
title: Citrix ingress controller
topic: Ingress controller
covers: The NetScaler (Citrix) ingress controller with Ingress and Listener
lead: >-
  With the Citrix ingress controller, TLS ends on the NetScaler ADC. Find out what it negotiates,
  and make sure the certificates your Listeners hand it have the keys you chose.
rules: [PQC001, PQC003, PQC004]
guides: [hybrid-key-exchange, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [controller-matrix]
---

# Introduction

## The issue

The Citrix ingress controller, now NetScaler, configures a NetScaler ADC from Kubernetes
resources. The key exchange is the ADC's, which the website's guides do not cover, so its
post-quantum support is not confirmed.

A `Listener` (`citrix.com`) names its certificates in `spec.certificates[].secret.name`, by
default in its own namespace, and a `preconfigured` entry names a certificate on the ADC.
cert-manager does not read annotations on a `Listener`, and a Certificate without a `privateKey`
gets RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Verify what you serve

The ADC terminates TLS, so test the virtual server your clients reach:

::: {.include src="shared/verify-tls.md"}
:::

If it shows no hybrid group, check NetScaler's documentation for your ADC version. For traffic
that must stay confidential for years, end its TLS at a component that documents
`X25519MLKEM768`. Keep TLS 1.3 allowed in the ADC's SSL profiles.

## Fix the certificate keys

Name a `Certificate`'s Secret in the `Listener`, or set the key in the annotations of an
`Ingress`. Check the key of a `preconfigured` certificate on the ADC.

::: {.include src="shared/certificate-keys.md"}
:::

## Keep it checked

`pqc-check` follows `Listener` and `Ingress` Secrets back to their Certificates. Four `tls_secret`
fields in `authpolicy` and `icappolicy` are not followed.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/citrix-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports.
