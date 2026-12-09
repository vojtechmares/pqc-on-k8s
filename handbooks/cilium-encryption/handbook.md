---
title: Cilium encryption and Cluster Mesh
topic: Encryption between nodes and clusters
covers: Cilium WireGuard and IPsec transparent encryption, Cluster Mesh, and the Hubble and Cluster Mesh certificates
lead: >-
  Cilium's WireGuard has no post-quantum protection, and its IPsec rests on a Secret. Keep both on,
  protect what they depend on, and add a hybrid key exchange end to end for data that must stay
  confidential.
rules: [PQC004, PQC010]
guides: [node-and-cluster-encryption, service-mesh, secrets-at-rest, certificate-keys, kyverno-policies, cli]
listed-on: [node-and-cluster-encryption]
---

# Introduction

## The issue

Encryption between nodes is worth keeping, but against an attacker who records traffic today and
breaks the key exchange later, it does less than it seems.

**WireGuard** uses the Noise IK handshake with Curve25519. Its
[protocol description](https://www.wireguard.com/protocol/) offers an optional pre-shared key "for,
say, post-quantum resistance", and the Cilium agent configures peers without one, per Cilium
1.20.5's source. A future attacker who can break X25519 can then decrypt recorded traffic.

**IPsec** takes static keys from the `cilium-ipsec-keys` Secret. There is no public key exchange
between nodes to break, so the protection rests on that Secret, now and in every backup of it.

**Cluster Mesh** "uses mTLS to secure control plane connections". The data between clusters is
encrypted only if WireGuard or IPsec is on, with the properties above. Its certificates, and
Hubble's, get RSA 2048 keys by default.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Keep WireGuard on

Do not turn WireGuard off because of this. It still protects against everyone who cannot break
X25519 today, which is everyone, and it encrypts traffic that would otherwise cross the network in
plaintext. It is enabled with the Helm values `encryption.enabled=true` and
`encryption.type=wireguard`, which set `enable-wireguard` in the `cilium-config` ConfigMap.

## Add hybrid TLS on top

For traffic that must stay confidential for years, add a hybrid key exchange end to end: TLS 1.3
with `X25519MLKEM768` in the application, or a service mesh that negotiates it, see the Linkerd and
Istio handbooks. Cilium's mutual authentication is beta and does not encrypt: it relies on
WireGuard or IPsec.

## Protect the IPsec Secret

Anyone who can read `cilium-ipsec-keys`, now or from a backup later, can decrypt recorded traffic.
Restrict `get` on it, encrypt Secrets at rest, and rotate the key as the
[documentation](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/) describes,
with the same procedure on every cluster of a Cluster Mesh. The documented example generates 20
random bytes for `rfc4106(gcm(aes))`, a 128-bit AES key and a 4-byte salt. AES-256 gives a larger
safety margin and is what CNSA 2.0 names.

## Fix the certificate keys

Cilium's Cluster Mesh and Hubble certificates come from one of three Helm methods. `helm`, the
default, creates RSA 2048 keys with the chart's `genCA` and `genSignedCert`. `cronJob` uses
Cilium's `certgen`, which leaves the key to cfssl's default, ECDSA P-256. `certmanager` creates
cert-manager Certificates, and without `hubble.tls.auto.privateKey` or
`clustermesh.apiserver.tls.auto.privateKey` they get cert-manager's default, RSA 2048. Use the
`certmanager` method with `privateKey` set to `algorithm: ECDSA` and `size: 384`, or provide your
own certificates.

## Keep it checked

The checks report `PQC010` when WireGuard is on in `cilium-config`, as a warning for the inventory,
not as a reason to turn encryption off. With `--inspect-secrets`, `pqc-check` reads the Hubble and
Cluster Mesh certificates. IPsec and Cilium's ztunnel encryption, which is beta, are not flagged.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -f policy/kyverno/meshes/cilium-wireguard.yaml
```
