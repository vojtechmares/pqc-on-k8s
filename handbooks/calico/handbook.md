---
title: Calico
topic: Encryption between nodes
covers: Calico Open Source WireGuard encryption, set in FelixConfiguration
lead: >-
  Calico's WireGuard encryption has no post-quantum protection. Keep it on, and add a hybrid key
  exchange end to end for the traffic that must stay confidential for years.
rules: [PQC010]
guides: [node-and-cluster-encryption, service-mesh, hybrid-key-exchange, kyverno-policies, cli]
listed-on: [node-and-cluster-encryption]
---

# Introduction

## The issue

Calico Open Source encrypts traffic between nodes with WireGuard, switched on with
`wireguardEnabled` and `wireguardEnabledV6` in `FelixConfiguration`, see
[Calico's documentation](https://docs.tigera.io/calico/latest/network-policy/encrypt-cluster-pod-traffic).

WireGuard uses the Noise IK handshake with Curve25519. Its
[protocol description](https://www.wireguard.com/protocol/) says: "If an additional layer of
symmetric-key crypto is required (for, say, post-quantum resistance), WireGuard also supports an
optional pre-shared key that is mixed into the public key cryptography." Felix configures peers
without one, and `FelixConfiguration` has no setting for it. That comes from reading the source of
Calico 3.33.1, not from documentation, and no post-quantum plan for WireGuard was found in Calico's
documentation.

So a future attacker who can break X25519 can decrypt traffic between nodes that was recorded
today. Calico's documentation says "Calico Open Source does not include cluster mesh"; Calico
Enterprise and Calico Cloud have one, which the website did not check.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Keep WireGuard on

Do not turn WireGuard off because of this. It still protects against everyone who cannot break
X25519 today, which is everyone, and it encrypts traffic that would otherwise cross the network in
plaintext.

```yaml
apiVersion: projectcalico.org/v3
kind: FelixConfiguration
metadata:
  name: default
spec:
  wireguardEnabled: true
  wireguardEnabledV6: true
```

## Add hybrid TLS on top

For traffic that must stay confidential for years, add a hybrid key exchange on top, end to end:
TLS 1.3 with `X25519MLKEM768` in the application, or a service mesh that negotiates it. Linkerd
does by default since 2.19, and Istio's sidecars from 1.32 per Istio's source code, see their
handbooks in this series.

## Find the traffic that needs it

Start with what carries the data that must stay confidential longest, often database and message
broker connections, and with calls out to third parties. Those connections need the hybrid key
exchange first, whatever the network underneath does. The database and broker handbooks in this
series show where each server sets it.

## Keep it checked

The checks report `PQC010` when WireGuard is enabled in a `FelixConfiguration`. It is a warning so
that the setting shows up in an inventory, not a reason to turn encryption off.

```sh
pqc-check                           # read-only, the current context
kubectl apply -f policy/kyverno/meshes/calico-wireguard.yaml
kubectl apply -f policy/kyverno/meshes/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
