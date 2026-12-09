---
title: image signing
topic: Image signing
covers: cosign, Fulcio and Notation signatures, verified by Kyverno or the Sigstore policy-controller
lead: >-
  Signatures are a later post-quantum problem than key exchange, but the keys your clusters verify
  are slow to change. Know where they are configured, retire weak ones, and plan for ML-DSA.
rules: [PQC014]
guides: [image-signing, certificate-keys, migration-overview, kyverno-policies, cli]
listed-on: [image-signing]
---

# Introduction

## The issue

An image signature is checked when the image is admitted. A forged signature needs the signing key
broken before the check, not years later from a recording, so a quantum computer threatens
signatures only once it exists. That makes them a later step than the key exchange.

Two things matter now. A weak classical key, such as RSA 2048, is a key someone could forge with
sooner. And a signing key that every cluster verifies for years is slow to change, so know where it
is configured before ML-DSA arrives.

What the tools sign with today:

- **cosign** `generate-key-pair` creates ECDSA P-256 keys. No ML-DSA option was found in cosign
  v3.1.6.
- **Fulcio**, keyless, issues certificates with ECDSA P-256, P-384 or P-521, RSA of 2048 to 4096
  bits, or Ed25519. Instances started with `--experimental-enable-pqc` issue ML-DSA certificates.
- **Notation** accepts RSASSA-PSS with 2048, 3072 or 4096 bits and ECDSA P-256, P-384 or P-521,
  and no ML-DSA.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Find the verifying keys

| Policy engine | Resource | Field |
| --- | --- | --- |
| Kyverno | `ImageValidatingPolicy`, `NamespacedImageValidatingPolicy` | `spec.attestors[].cosign.key.data`, `spec.attestors[].notary.certs.value` |
| Kyverno, legacy | `ClusterPolicy`, `Policy` | `spec.rules[].verifyImages[].attestors[].entries[].keys.publicKeys` and `certificates.cert` |
| Sigstore policy-controller | `ClusterImagePolicy` | `spec.authorities[].key.data` |

Keys can also come from a KMS or a Secret, or be replaced by keyless verification against Fulcio.
Those are not in the resource, so list them by hand.

## Retire weak keys

The baseline profile accepts ECDSA and Ed25519 keys and RSA above 2048 bits, so a cosign key from
`generate-key-pair` passes. The strict profile accepts only ECDSA P-384, which rules cosign's
generated keys out. Moving to a new key means signing with both for a while and listing both public
keys, so that images signed before the change still verify.

## Plan for ML-DSA

The Sigstore project describes its plans for post-quantum signatures in
[a 2025 blog post](https://blog.sigstore.dev/post-quantum-2025/), and Go 1.27 has a `crypto/mldsa`
package that Go based signing tools can build on. Practise the dual-key rotation above now, as the
switch to ML-DSA will be one.

## Keep it checked

`pqc-check` reports `PQC014` for every PEM public key and certificate in the fields above that the
profile does not accept. In cluster mode it lists the resources itself, and with `-f` it reads them
from your manifests. It is CLI only.

```sh
pqc-check                           # read-only, the current context
pqc-check -f policies/ --profile strict
```
