---
title: HAProxy
topic: Ingress controller
covers: The HAProxy Kubernetes Ingress Controller by HAProxy Technologies, and HAProxy Ingress
lead: >-
  HAProxy documents hybrid post-quantum key exchange for its own builds, not for the ingress
  controller images. Test what your controller serves, and check the certificate keys the tools
  cannot follow.
rules: [PQC001, PQC002, PQC004, PQC005]
guides: [hybrid-key-exchange, tls-settings, certificate-keys, controller-matrix, cli]
listed-on: [hybrid-key-exchange, controller-matrix]
---

# Introduction

## The issue

HAProxy was the second most used ingress provider in the CNCF end user survey of 2021, at 32.5%.
Two controllers run it on Kubernetes: the HAProxy Kubernetes Ingress Controller by HAProxy
Technologies, and HAProxy Ingress. Both take their TLS certificates from `Ingress`
`spec.tls[].secretName`.

[HAProxy writes](https://www.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy)
that HAProxy Enterprise 3.2 and later and HAProxy Community 3.3 and later support hybrid key
exchange, but only "when HAProxy is built by us", for Enterprise or the Community Performance
Packages. The post does not mention the Kubernetes ingress controller image. Whether your
controller offers `X25519MLKEM768` is therefore not confirmed either way.

The HAProxy Technologies controller also has a default certificate, set by the `ssl-certificate`
setting on its ConfigMap or the `--default-ssl-certificate` flag. Neither is a resource the tools
here scan, so a weak key there goes unreported.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Test the key exchange

Start with the test, as nothing in the cluster tells you what the image is built with:

::: {.include src="shared/verify-tls.md"}
:::

## Decide where it is missing

If the test shows no hybrid group, check with HAProxy Technologies or your image's maintainer
whether a controller image built with a supporting HAProxy exists for your version. For traffic
that must stay confidential for years, the alternative is to end its TLS at a controller that
documents `X25519MLKEM768`, see the other handbooks in this series.

## Fix the certificate keys

Set the key where cert-manager creates the Certificate for an Ingress.

::: {.include src="shared/certificate-keys.md"}
:::

## Check the default certificate

The default certificate of the HAProxy Technologies controller is not followed by `pqc-check`.
If it is kept in a Secret, read its key size from there yourself:

```sh
kubectl get secret <default-cert> -n <namespace> -o jsonpath='{.data.tls\.crt}' \
  | base64 -d | openssl x509 -noout -text | grep -E "Public Key Algorithm|Public-Key"
```

The controller's custom resources, `Global`, `Defaults`, `Backend`, `TCP`, `Frontend` and
`ValidationRules`, were read in full: none refers to a Kubernetes Secret. HAProxy Ingress has no
custom resource definitions in its repository.

## Keep it checked

`pqc-check` follows every Ingress to the Certificate behind its Secret, and with
`--inspect-secrets` reads the certificate itself:

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
```
