---
title: Talos Linux
topic: Kubernetes distribution
covers: Talos Linux machine configuration, the cluster CAs, the service account key, TLS settings and encryption at rest
lead: >-
  Talos already requires TLS 1.3 for the control plane and encrypts Secrets at rest. What is left
  are the key types, which you can only choose by generating the CAs yourself.
rules: [PQC009, PQC012, PQC013]
guides: [distributions, control-plane, secrets-at-rest, certificate-keys, cli]
listed-on: [control-plane, distributions, secrets-at-rest]
---

# Introduction

## The issue

Talos Linux generates the Kubernetes, aggregator and etcd CAs with ECDSA P-256 and the Talos API
CA with Ed25519, per
[`ca.go`](https://github.com/siderolabs/talos/blob/v1.14.7/pkg/machinery/config/generate/secrets/ca.go)
at v1.14.7, and the service account key with RSA 4096, per
[`bundle.go`](https://github.com/siderolabs/talos/blob/v1.14.7/pkg/machinery/config/generate/secrets/bundle.go).
The code explains the RSA choice: "some external systems (e.g., AWS IAM roles for
service accounts) do not accept ECDSA signed tokens." `talosctl gen config` has no option for any
of the key types. The baseline profile accepts them all. The strict profile, which accepts only
ECDSA P-384, does not.

The rest is in good order. Talos sets `--tls-min-version=VersionTLS13` on the API server, the
controller manager and the scheduler, and `tlsMinVersion: VersionTLS13` on the kubelet, and sets no
curve list, so the components offer `X25519MLKEM768` by default. It encrypts Secrets at rest with
`secretbox` and a 32 byte key, and you cannot override `--encryption-provider-config`.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Choose the key types up front

The CAs and the service account key are part of the machine configuration, so you can generate
them yourself before the cluster is created. In Talos 1.14 they are the documents
`KubeAPIServerCAConfig` and `KubeAggregatorCAConfig`, with `issuingCA` and `acceptedCAs`, and
`KubeServiceAccountConfig`. Older configurations use `cluster.ca`, `cluster.aggregatorCA`,
`cluster.etcd.ca` and `cluster.serviceAccount`. Talos reads RSA, ECDSA and Ed25519 keys. The
website did not test it with P-384.

Before you replace the RSA 4096 service account key with ECDSA, check that everything that
consumes your tokens accepts ECDSA, for the reason the Talos code gives.

## Know what rotation covers

[`talosctl rotate-ca`](https://docs.siderolabs.com/talos/v1.14/security/ca-rotation) rotates the
Talos API CA and the Kubernetes API CA: "Other Kubernetes secrets might need to be rotated manually
as required." The page does not mention the service account key, so plan that one yourself.

## Keep the hybrid key exchange

Leave the curves unset unless a policy requires a list. Then include `4588` (`X25519MLKEM768`). In
Talos 1.14 kubelet settings go in the
[`KubeletConfig`](https://docs.siderolabs.com/talos/v1.14/reference/configuration/kubernetes/kubeletconfig)
document, component flags in the `extraArgs` of `KubeAPIServerConfig`,
`KubeControllerManagerConfig` and `KubeSchedulerConfig`:

```yaml
apiVersion: v1alpha1
kind: KubeletConfig
config:
  tlsCurvePreferences: [4588, 23]
```

Older configurations use `cluster.apiServer.extraArgs` and `machine.kubelet.extraConfig`, which
Talos 1.14 deprecates.

## Keep encryption at rest current

Talos 1.14 deprecates `cluster.secretboxEncryptionSecret` in favour of the
`KubeEtcdEncryptionConfig` document, which holds a full `EncryptionConfiguration`. Keep a real
provider first: the checks flag one whose first provider is `identity`. Talos's disk encryption
with a network KMS protects the disks, not the Kubernetes Secrets.

## Keep it checked

Talos runs the control plane as static Pods, whose flags `pqc-check` reads through their mirror
Pods. With `-f` it also reads the machine configuration that `talosctl gen config` writes, in both
formats, for the CAs, the curve lists and encryption at rest:

```sh
pqc-check                           # read-only, the current context
pqc-check -f controlplane.yaml      # the machine configuration
```
