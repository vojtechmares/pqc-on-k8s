---
title: Skupper
topic: Encryption between clusters
covers: Skupper links between sites, its routers and the TLS Secrets of Link, Listener, Connector and RouterAccess
lead: >-
  Skupper links sites with mutual TLS, so its key exchange is whatever the router image's OpenSSL
  offers, and its own certificates get RSA 2048 keys. Test the routers, and check the keys.
rules: [PQC004]
guides: [node-and-cluster-encryption, service-mesh, hybrid-key-exchange, certificate-keys, cli]
listed-on: [node-and-cluster-encryption]
---

# Introduction

## The issue

[Skupper](https://skupper.io/) connects sites with mutual TLS links between its routers. Two things
decide how well that traffic is protected:

- **The key exchange.** The routers use the OpenSSL of their base image, which is not pinned to a
  version. OpenSSL 3.5 and later offer `X25519MLKEM768` by default, so whether your links
  negotiate a hybrid key exchange depends on the image. The website did not test it.
- **The certificates.** Skupper's controller generates RSA 2048 keys for the certificates it
  creates. The baseline profile flags them. They sign the handshake rather than protect recorded
  traffic, so this is hygiene and preparation.

`Link`, `Listener`, `Connector` and `RouterAccess` resources name their TLS Secret in
`spec.tlsCredentials`.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Check the router image

Find which OpenSSL the router image of your Skupper version is built on. OpenSSL 3.5 changed its
defaults: "The default TLS supported groups list has been changed to include and prefer hybrid PQC
KEM groups", and the default keyshares now "offer X25519MLKEM768" and X25519, per its
[release notes](https://github.com/openssl/openssl/blob/master/NEWS.md). An image with an older
OpenSSL negotiates a classical key exchange on every link. Nothing in the cluster shows the
version, so read it from the image.

## Check the certificate keys

`pqc-check --inspect-secrets` reads the certificates in the Secrets that Skupper resources
reference. Where you provide a Secret in `spec.tlsCredentials` yourself, issue it with an ECDSA
P-384 or RSA 4096 key, for example from a cert-manager Certificate with `privateKey` set.

## Add hybrid TLS on top

For traffic that must stay confidential for years and until your links are confirmed to negotiate
the hybrid group, add it end to end: TLS 1.3 with `X25519MLKEM768` in the application.

## Keep it checked

```sh
pqc-check --inspect-secrets         # read-only, the current context
```
