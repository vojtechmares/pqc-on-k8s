---
title: Migration overview for Kubernetes
description: What the December 2026 statements say, what they do not say, and a practical order of work for a Kubernetes platform team.
section: Context
order: 1
---

## What the sources say

On 2 December 2026 the Office of the National Cyber Director, the NSA and CISA published a
[joint statement on recent advances in cryptographic and cybersecurity capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).
Read it in full, it is short. The parts that matter for platform teams:

- It says American "SI companies have disclosed discoveries that impact the security of some cryptography currently in use".
- It gives the current assessment that these advances "do not present an immediate and widespread threat to that cryptography".
- It calls on industry and government "to work together to expeditiously upgrade our digital infrastructure and cybersecurity capabilities".
- It refers to Executive Order 14412, "Securing the Nation Against Advanced Cryptographic Attacks", signed in June 2026, which aims to accelerate the transition to a post-quantum cryptography readiness posture.

A few days later Anthropic and OpenAI published a
[joint statement](https://www.anthropic.com/news/joint-statement-cryptography)
saying their researchers had separately found weaknesses in some of the cryptography that protects
the internet. They say these findings do not affect NIST's post-quantum standards, that they
reported them to the US government, and that both companies are bringing the migration of their
own systems forward to the first half of 2027. They also say that anyone can address the
challenge by taking the steps the NSA has laid out.

Nine companies, including Anthropic, OpenAI, Google, Microsoft, Amazon and Cloudflare, also
[signed a statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)
supporting the government guidance to move to the algorithms in the NIST post-quantum standards
as soon as possible.

## What the sources do not say

> The public statements do not name the affected algorithms, and the labs say they are not
> publishing their methods. The CISA statement has no technical checklist and no deadline.
> Do not read more into them than that.

What follows is therefore built on the stable, public parts: the NIST post-quantum standards and
the standard engineering advice to inventory, remove weak classical cryptography and enable
hybrid key exchange. It is not a reaction to a specific disclosed attack.

## The standards to move to

NIST published the first three post-quantum standards in 2024:

| Standard | Algorithm | Used for |
| --- | --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM | Key establishment, for example in TLS key exchange |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA | Digital signatures, for example in certificates |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA | Digital signatures, a hash based alternative |

NIST's transition timeline is in [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final),
published in its final version on 27 October 2026. The program overview is on the
[NIST PQC project page](https://csrc.nist.gov/projects/post-quantum-cryptography).

## A practical order of work

The order matters. The first steps are cheap and the later ones depend on your vendors.

1. **Inventory.** Find out which certificates, keys and TLS endpoints you have. Run
   [`pqc-check`](/guides/cli) against your clusters. It reports weak keys even where
   cert-manager is not the issuer, if you let it read the referenced Secrets. Or have a coding
   agent run the same checks with the [agent skill](/guides/agent-skill).
2. **Stop creating weak keys.** cert-manager issues RSA 2048 when you do not say otherwise. Fix
   that in your Certificates and in the annotations on your Ingresses and Gateways, then keep it
   fixed with the [Kyverno policies](/guides/kyverno-policies). See
   [certificate key choices](/guides/certificate-keys).
3. **Enable hybrid key exchange on your ingress.** This is the step that changes how
   recorded traffic can be decrypted in the future, and the one you can take today. See
   [hybrid key exchange](/guides/hybrid-key-exchange).
4. **Tighten TLS versions and cipher suites** while you are in the same configuration. See
   [TLS settings per controller](/guides/tls-settings).
5. **Cover what is not at the ingress.** Service mesh mTLS, see
   [service mesh mTLS](/guides/service-mesh), and encryption between nodes and clusters, see
   [encryption between nodes and clusters](/guides/node-and-cluster-encryption). Then cloud
   load balancers, see [cloud load balancers](/guides/cloud-load-balancers), database and message
   broker connections, see [databases and message brokers](/guides/databases-and-brokers),
   connections from gateways to backends, see [backend TLS](/guides/backend-tls), the control
   plane and its webhooks, see [control plane keys](/guides/control-plane), and anything that
   calls out to third parties. Encrypt Secrets at rest while you are there, see
   [Secrets at rest](/guides/secrets-at-rest).
6. **Plan signature migration.** Post-quantum certificates depend on your CA, your clients and
   cert-manager support. cert-manager's `privateKey.algorithm` accepts only `RSA`, `ECDSA` and
   `Ed25519` today, so there is little to do here yet except to stay informed and to keep
   certificate lifetimes short enough to rotate. The same goes for the keys that verify image
   signatures, see [image signing keys](/guides/image-signing).

## Why key exchange comes first

An attacker who records encrypted traffic today can decrypt it later if the key exchange is
broken. That risk applies to data that must stay confidential for years. Certificate signatures
protect authentication while a connection is being set up, so a break there cannot be used
against traffic that was already protected. That is why this site puts hybrid key exchange ahead
of certificate signatures, and why the certificate key policies here are hygiene and
preparation rather than a post-quantum fix.

## Sources

See [references](/references) for every primary source used on this site.
