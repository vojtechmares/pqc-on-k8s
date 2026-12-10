---
title: Apache APISIX
topic: Ingress controller
covers: The Apache APISIX Ingress Controller with Ingress and ApisixTls
lead: >-
  No Apache APISIX documentation on post-quantum key exchange was found. Test what your gateway
  serves, and make sure the certificates behind your ApisixTls resources have the keys you chose.
rules: [PQC001, PQC002, PQC003, PQC004]
guides: [hybrid-key-exchange, tls-settings, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, controller-matrix]
---

# Introduction

## The issue

The Apache APISIX Ingress Controller serves `Ingress` resources and its own `ApisixTls`, which
names a TLS Secret in `spec.secret.name` and `spec.secret.namespace`.

Whether APISIX negotiates a hybrid key exchange was not confirmed: no documentation was found
while the website's guides were written. That is not the same as not supported, so test your
version.

cert-manager reads its annotations on `Ingress`, `Gateway` and `ListenerSet` resources only. On an `ApisixTls` an
annotation does nothing, which can leave you believing a key size is set when it is not, and a
Certificate without a `privateKey` gets RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

## Decide where it is missing

If the test shows no hybrid group, check the APISIX documentation for your version again, as
support may have arrived since. For traffic that must stay confidential for years, end its TLS at
a component that documents `X25519MLKEM768`, see the other handbooks in this series.

Keep TLS 1.3 allowed wherever you set TLS versions: the hybrid groups need it.

## Fix the certificate keys

Create a `Certificate` with the key you want and name its Secret in the `ApisixTls`
`spec.secret`. For an `Ingress`, set the key in the cert-manager annotations.

::: {.include src="shared/certificate-keys.md"}
:::

## Keep it checked

`pqc-check` follows `ApisixTls` and `Ingress` Secrets back to their Certificates, and warns about
cert-manager annotations on an `ApisixTls`:

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/apisix-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
