---
title: Encryption between nodes and clusters
description: What WireGuard, IPsec and the cluster mesh tunnels of Cilium, Calico, Submariner and Skupper protect against a future quantum attacker, and what they leave to TLS.
section: Hardening
order: 6
---

## The short answer

Encryption in the network layer, between nodes or between clusters, is worth keeping. Against an
attacker who records traffic today and breaks the key exchange later, it does less than it seems:

- **WireGuard** in Cilium and Calico uses an X25519 key exchange and no pre-shared key, so it has
  no post-quantum protection.
- **IPsec** in Cilium uses static keys from a Kubernetes Secret, with no key exchange to break.
  Its protection rests on that Secret.
- **Cluster mesh tunnels** inherit whichever of the two they use, or have no encryption at all.

For traffic that must stay confidential for years, add a hybrid key exchange on top, end to end:
TLS 1.3 with `X25519MLKEM768` in the application, or a [service mesh](/guides/service-mesh/) that
negotiates it.

## WireGuard

WireGuard uses the Noise IK handshake with Curve25519. Its
[protocol description](https://www.wireguard.com/protocol/) says: "If an additional layer of
symmetric-key crypto is required (for, say, post-quantum resistance), WireGuard also supports an
optional pre-shared key that is mixed into the public key cryptography." Without one, a future
attacker who can break X25519 can decrypt recorded traffic.

| Project | Pre-shared key | Enabled by |
| --- | --- | --- |
| [Cilium](https://docs.cilium.io/en/stable/security/network/encryption-wireguard/) | No. The agent configures peers without one. | Helm `encryption.enabled=true` and `encryption.type=wireguard`, which sets `enable-wireguard` in the `cilium-config` ConfigMap. |
| [Calico](https://docs.tigera.io/calico/latest/network-policy/encrypt-cluster-pod-traffic) | No. Felix configures peers without one, and `FelixConfiguration` has no setting for it. | `wireguardEnabled` and `wireguardEnabledV6` in `FelixConfiguration`. |
| [Submariner](https://submariner.io/getting-started/architecture/gateway-engine/) | Yes. The WireGuard cable driver derives one from the IPsec pre-shared key and refuses to start with the default value. | `cableDriver: wireguard`. |

"No" in this table comes from reading the source of Cilium 1.20.5 and Calico 3.33.1, not from
documentation. Neither project documents a post-quantum plan for WireGuard that I could find.

Do not turn WireGuard off because of this. It still protects against everyone who cannot break
X25519 today, which is everyone, and it encrypts traffic that would otherwise cross the network in
plaintext.

## IPsec in Cilium

Cilium's [IPsec mode](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/) takes
its keys from the `cilium-ipsec-keys` Secret, in the format "key-id encryption-algorithms
PSK-in-hex-format key-size". There is no public key exchange between nodes, so a quantum attack
on key exchange does not apply. What matters instead:

- **The Secret.** Anyone who can read it, now or from a backup later, can decrypt recorded
  traffic. Restrict `get` on it and encrypt Secrets at rest.
- **Rotation.** Rotate the key as the documentation describes, with the same procedure on every
  cluster of a Cluster Mesh.
- **Key size.** The documented example generates 20 random bytes for `rfc4106(gcm(aes))`, which
  [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106) splits into a 128-bit AES key and a 4-byte
  salt. AES-256 gives a larger safety margin and is what CNSA 2.0 names, see
  [TLS settings](/guides/tls-settings/).

## Cilium Cluster Mesh

[Cluster Mesh](https://docs.cilium.io/en/stable/network/clustermesh/setup/) "uses mTLS to secure
control plane connections within and between clusters". The data between clusters is encrypted
only if WireGuard or IPsec is on, with the properties above. The WireGuard documentation says the
`clustermesh-apiserver` "will forward the necessary WireGuard public keys automatically to remote
clusters".

Cilium's own certificates, for Cluster Mesh and for Hubble, come from one of three methods in the
Helm chart:

| Method | Keys |
| --- | --- |
| `helm`, the default | The chart's `genCA` and `genSignedCert` functions create RSA 2048 keys. |
| `cronJob` | Cilium's `certgen`, which leaves the key to cfssl's default, ECDSA P-256. |
| `certmanager` | cert-manager `Certificate` resources. The chart sets only `rotationPolicy: Always`, so without `hubble.tls.auto.privateKey` or `clustermesh.apiserver.tls.auto.privateKey` they get cert-manager's default, RSA 2048. |

The RSA 2048 keys are flagged by the baseline profile. They are signature keys, so this is hygiene
rather than a post-quantum fix: set the `certmanager` method with `privateKey` `algorithm: ECDSA`
and `size: 384`, or provide your own certificates.

Cilium's ztunnel encryption and its mutual authentication are beta, and the documentation says
neither works with Cluster Mesh today.

## Calico

Calico Open Source encrypts between nodes with WireGuard only, see above. Its documentation says
"Calico Open Source does not include cluster mesh"; Calico Enterprise and Calico Cloud have one,
and I did not check them.

## Submariner

Submariner connects clusters through gateway nodes with a cable driver,
[set with `--cable-driver`](https://submariner.io/operations/deployment/subctl/):

| Driver | Encryption |
| --- | --- |
| `libreswan`, the default | IPsec, authenticated by default with a pre-shared key. Submariner sets no IKE proposals, so Libreswan's defaults apply. Libreswan 5.4 [added ML-KEM-768 to IKE](https://github.com/libreswan/libreswan/blob/main/CHANGES), but Submariner does not turn it on, and the Libreswan version depends on the gateway image. Not confirmed either way. |
| `wireguard` | WireGuard with a pre-shared key, see above. Of the WireGuard setups on this page, the only one with the extra symmetric layer. |
| `vxlan` | None. Submariner calls it "an un-encrypted tunnel implementation". Use it only where the network between the clusters is already encrypted. |

The pre-shared key is shared by every cluster that joins the broker. Treat it like the Cilium IPsec
Secret.

## Skupper

[Skupper](https://skupper.io/) connects sites with mutual TLS links between its routers. Its
controller generates RSA 2048 keys for the certificates it creates. The routers use the OpenSSL
of their base image, which is not pinned to a version, so whether they negotiate a hybrid key
exchange depends on the image. I did not test it.

`Link`, `Listener`, `Connector` and `RouterAccess` resources name their TLS Secret in
`spec.tlsCredentials`.

## What the tools here check

| Rule | Checks |
| --- | --- |
| `PQC010` | WireGuard enabled in `cilium-config` or in a Calico `FelixConfiguration`. Reported as a warning so it shows up in an inventory, not as a reason to turn encryption off. |
| `PQC008` | A Submariner resource with `cableDriver: vxlan`. |
| `PQC004` | With `--inspect-secrets`, the certificates in Cilium's Hubble and Cluster Mesh Secrets, and in the Secrets that Skupper resources reference. |

Cilium IPsec, Cilium ztunnel and the Submariner `libreswan` driver are not flagged, because what
they do against a quantum attacker is either not a key exchange question or not confirmed. The
Kyverno policies for these checks are opt-in, in `policy/kyverno/meshes/`, see
[Kyverno policies](/guides/kyverno-policies/#service-mesh-and-cluster-mesh-checks).

## Related

- [Service mesh mTLS](/guides/service-mesh/)
- [Hybrid key exchange on your ingress](/guides/hybrid-key-exchange/)
- [Migration overview](/guides/migration-overview/)
