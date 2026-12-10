---
title: Submariner
topic: Encryption between clusters
covers: Submariner's cable drivers, libreswan, WireGuard and VXLAN, and the pre-shared key
lead: >-
  Submariner's cable driver decides how traffic between clusters is protected, and one of them does
  not encrypt at all. Pick the driver on purpose, protect the pre-shared key, and add hybrid TLS on
  top.
rules: [PQC008]
guides: [node-and-cluster-encryption, service-mesh, secrets-at-rest, kyverno-policies, cli]
listed-on: [node-and-cluster-encryption]
---

# Introduction

## The issue

Submariner connects clusters through gateway nodes with a cable driver,
[set with `--cable-driver`](https://submariner.io/operations/deployment/subctl/):

| Driver | Encryption |
| --- | --- |
| `libreswan`, the default | IPsec, authenticated by default with a pre-shared key. Submariner sets no IKE proposals, so Libreswan's defaults apply. Libreswan 5.4 added ML-KEM-768 to IKE, but Submariner does not turn it on, and the Libreswan version depends on the gateway image. Not confirmed either way. |
| `wireguard` | WireGuard with a pre-shared key that the driver derives from the IPsec pre-shared key. It refuses to start with the default value. |
| `vxlan` | None. Submariner calls it "an un-encrypted tunnel implementation". |

WireGuard's [protocol description](https://www.wireguard.com/protocol/) offers its pre-shared key
as an extra symmetric layer "for, say, post-quantum resistance". Of the WireGuard setups the
website covers, Submariner's is the only one that uses it. The pre-shared key is shared by every
cluster that joins the broker.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Stop using VXLAN on untrusted networks

Use the `vxlan` driver only where the network between the clusters is already encrypted. Anywhere
else, traffic between clusters crosses it in plaintext.

## Choose the driver on purpose

`libreswan` is the default, and its post-quantum status is not confirmed. The `wireguard` driver
mixes a pre-shared key into WireGuard's key exchange, the layer WireGuard itself offers for
post-quantum resistance. Either way, neither replaces a hybrid key exchange in TLS for data that
must stay confidential for years.

## Protect the pre-shared key

Every cluster that joins the broker shares it, and the WireGuard driver derives its key from it.
Treat it like any key that protects recorded traffic: restrict who can read it, encrypt Secrets
at rest, keep it out of Git and CI logs, and rotate it.

## Add hybrid TLS on top

For traffic that must stay confidential for years, add a hybrid key exchange end to end: TLS 1.3
with `X25519MLKEM768` in the application, or a service mesh that negotiates it, see the Linkerd and
Istio handbooks in this series.

## Keep it checked

The checks report `PQC008` for a Submariner resource with `cableDriver: vxlan`. The `libreswan`
driver is not flagged, as its post-quantum status is not confirmed.

```sh
pqc-check                           # read-only, the current context
kubectl apply -f policy/kyverno/meshes/submariner-vxlan.yaml
kubectl apply -f policy/kyverno/meshes/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
