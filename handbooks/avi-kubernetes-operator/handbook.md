---
title: Avi Kubernetes Operator
topic: Ingress controller
covers: The VMware Avi Kubernetes Operator with Ingress and HostRule
lead: >-
  With the Avi Kubernetes Operator, TLS ends on Avi service engines, outside the cluster. Find out
  what they negotiate, and make sure the certificates your HostRules hand them have the keys you
  chose.
rules: [PQC001, PQC003, PQC004, PQC006]
guides: [hybrid-key-exchange, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [controller-matrix]
---

# Introduction

## The issue

The VMware Avi Kubernetes Operator configures Avi from Kubernetes resources, and its repository is
archived. The key exchange your clients get is Avi's, which the website's guides do not cover, so
its post-quantum support is not confirmed.

A `HostRule` (`ako.vmware.com`) names its certificate in
`spec.virtualhost.tls.sslKeyCertificate`, and its `alternateCertificate`. With `type: secret` that
is a Kubernetes Secret, whose namespace the HostRule does not state. With `type: ref` it names an
object in the Avi controller. cert-manager does not read annotations on a `HostRule`, so a key size
set there does nothing, and a Certificate without a `privateKey` gets RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Verify what you serve

Avi terminates TLS, so test the virtual service your clients reach:

::: {.include src="shared/verify-tls.md"}
:::

If it shows no hybrid group, check VMware's documentation for your Avi version. For traffic that
must stay confidential for years, end its TLS at a component that documents `X25519MLKEM768`.

## Fix the certificate keys

Create a `Certificate` with the key you want and reference its Secret with `type: secret`. For an
`Ingress`, set the key in the cert-manager annotations. A `type: ref` certificate lives in the Avi
controller and is not visible from the cluster: check its key there.

::: {.include src="shared/certificate-keys.md"}
:::

## Keep it checked

`pqc-check` follows `HostRule` Secrets to their Certificates, in the HostRule's namespace first,
then as a unique Certificate for that Secret name anywhere. A `MultiClusterIngress` `spec.secretName` is not
followed.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/avi-ako-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
