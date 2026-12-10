---
title: F5 BIG-IP CIS
topic: Ingress controller
covers: F5 BIG-IP Container Ingress Services with Ingress and TLSProfile
lead: >-
  With Container Ingress Services, TLS ends on the BIG-IP, outside the cluster. Find out what it
  negotiates, and make sure the certificates your TLSProfiles hand it have the keys you chose.
rules: [PQC001, PQC003, PQC004, PQC006]
guides: [hybrid-key-exchange, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [controller-matrix]
---

# Introduction

## The issue

F5 BIG-IP Container Ingress Services configures a BIG-IP from Kubernetes resources. "F5" was the
fifth most used ingress provider in the CNCF end user survey of 2021, at 16.5%, a figure that also
covers F5's NGINX products. The key exchange your clients get is the BIG-IP's, which the website's
guides do not cover, so its post-quantum support is not confirmed.

A `TLSProfile` (`cis.f5.com`) hands the BIG-IP a certificate in `spec.tls.clientSSL` or
`clientSSLs[]`. With `spec.tls.reference` `secret` or `hybrid`, those name Secrets, in a namespace
the profile does not state, and a value with a slash is a BIG-IP path. cert-manager does not read
annotations on a `TLSProfile`, and a Certificate without a `privateKey` gets RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Verify what you serve

The BIG-IP terminates TLS, so test the virtual server your clients reach:

::: {.include src="shared/verify-tls.md"}
:::

If it shows no hybrid group, check F5's documentation for your BIG-IP version. For traffic that
must stay confidential for years, end its TLS at a component that documents `X25519MLKEM768`.
Keep TLS 1.3 allowed in the client SSL profiles.

## Fix the certificate keys

Name a `Certificate`'s Secret in `clientSSL` or `clientSSLs`, or set the key in the annotations of
an `Ingress`. Check the key of a certificate kept on the BIG-IP itself there. `serverSSL` and
`serverSSLs` hold backend certificates and are not followed.

::: {.include src="shared/certificate-keys.md"}
:::

## Keep it checked

`pqc-check` follows `TLSProfile` Secrets to their Certificates, in the profile's namespace first,
then as a unique Certificate for that Secret name anywhere. How CIS itself resolves the name was not read, as
F5 does not publish the controller source.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/f5-cis-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
