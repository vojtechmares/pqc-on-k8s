---
title: Image signing keys
description: The keys that admission policies verify container image signatures with, what cosign, Notation and Fulcio use today, where ML-DSA stands, and what the checks flag.
section: Hardening
order: 14
---

## Why signatures are a later problem

An image signature is checked when the image is admitted. A forged signature needs the signing key
broken before the check, not years later from a recording, so a quantum computer is a threat to
signatures only once it exists. That makes them a later step than the key exchange, see
[why key exchange comes first](/guides/migration-overview/#why-key-exchange-comes-first).

Two things still matter now. A weak classical key, such as RSA 2048, is a key someone could forge
with sooner. And a signing key verified by every cluster for years is slow to change, so know
where it is configured before ML-DSA arrives.

## What the tools sign with today

| Tool | Keys |
| --- | --- |
| cosign | `cosign generate-key-pair` creates ECDSA P-256 keys: its source says "GeneratePrivateKey generates an ECDSA private key with the P-256 curve." I found no ML-DSA option in cosign v3.1.6. |
| Fulcio, keyless | Issued certificates may hold ECDSA P-256, P-384 or P-521, RSA of 2048 to 4096 bits, or Ed25519. Instances started with `--experimental-enable-pqc` issue ML-DSA certificates, see the [certificate specification](https://github.com/sigstore/fulcio/blob/main/docs/certificate-specification.md). |
| Notation | The [signature specification](https://github.com/notaryproject/specifications/blob/main/specs/signature-specification.md) accepts RSASSA-PSS with 2048, 3072 or 4096 bits and ECDSA P-256, P-384 or P-521: "For RSA public key, the key length MUST be 2048 bits or higher." No ML-DSA. |

The Sigstore project describes its plans for post-quantum signatures in
[a 2025 blog post](https://blog.sigstore.dev/post-quantum-2025/). Go 1.27 has a `crypto/mldsa`
package, which Go based signing tools can build on.

## Where the verifying keys live

| Policy engine | Resource | Field |
| --- | --- | --- |
| Kyverno | `ImageValidatingPolicy` and `NamespacedImageValidatingPolicy` | `spec.attestors[].cosign.key.data`, `spec.attestors[].notary.certs.value` |
| Kyverno, legacy | `ClusterPolicy` and `Policy` | `spec.rules[].verifyImages[].attestors[].entries[].keys.publicKeys` and `certificates.cert` |
| Sigstore policy-controller | `ClusterImagePolicy` | `spec.authorities[].key.data` |

Keys can also be referenced from a KMS or a Secret, or replaced by keyless verification against
Fulcio. Those are not in the resource, so the checks below cannot read them.

| Profile | Accepts |
| --- | --- |
| Baseline | ECDSA and Ed25519 keys, and RSA above 2048 bits. A cosign key from `generate-key-pair` passes. |
| Strict | Only ECDSA P-384, which rules out keys from `cosign generate-key-pair`. |

Moving to a new key means signing with both for a while and listing both public keys, so that
images signed before the change still verify.

## What the tools here check

| Rule | Checks |
| --- | --- |
| `PQC014` | Every PEM public key and certificate in the fields above, against the key profile. CLI only. |

In cluster mode `pqc-check` lists these resources itself. With `-f` it reads them from your
manifests.

## Related

- [Certificate key choices](/guides/certificate-keys/)
- [Migration overview](/guides/migration-overview/)
