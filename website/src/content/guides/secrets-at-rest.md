---
title: Secrets at rest
description: Why the private keys in TLS Secrets need encryption at rest, which providers Kubernetes offers, what managed clusters do by default, and what the checks flag.
section: Hardening
order: 10
---

## Why it belongs here

Every TLS Secret holds a private key. Without encryption at rest, the API server writes it to
etcd as it is, and anyone who reads etcd, a disk or a backup of it gets the key. A backup kept for
years is the same risk as recorded traffic: it waits for whoever gets hold of it. Encryption at
rest is symmetric, so a quantum computer does not break it the way it breaks a key exchange. What
matters is that it is on, and that the key is long and kept away from the data.

## How Kubernetes encrypts

The API server reads an `EncryptionConfiguration` file given with `--encryption-provider-config`.
For each resource, "The first provider in the list is used to encrypt resources written into the
storage", and the others are tried in order when reading, see
[encrypting confidential data at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/).
That page lists the providers:

| Provider | Key | What the documentation says |
| --- | --- | --- |
| `identity` | none | No encryption. "The identity provider is the default if you do not specify otherwise." |
| `aescbc` | 16, 24 or 32 bytes | "Not recommended due to CBC's vulnerability to padding oracle attacks." |
| `aesgcm` | 16, 24 or 32 bytes | "Not recommended for use except when an automated key rotation scheme is implemented." |
| `secretbox` | 32 bytes | XSalsa20 and Poly1305, "relatively new encryption technologies that may not be considered acceptable in environments that require high levels of review". |
| `kms` v1 | in a KMS | Deprecated since Kubernetes 1.28 and disabled by default since 1.29. |
| `kms` v2 | in a KMS | Envelope encryption: a remote key encryption key protects the data keys. |

For `aescbc`, `aesgcm` and `secretbox` the documentation notes "Key material accessible from
control plane host": the key sits in the configuration file, next to the data it protects. KMS v2 keeps the key encryption key outside the cluster,
which is the better choice:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["secrets"]
    providers:
      - kms:
          apiVersion: v2
          name: vault
          endpoint: unix:///var/run/kms-plugin/socket.sock
      - identity: {}
```

`identity` comes last, so that Secrets written before the change can still be read. Encryption
applies to what is written, so rewrite the existing Secrets once, as the documentation shows:

```sh
kubectl get secrets --all-namespaces -o json | kubectl replace -f -
```

I checked this on K3s. After `--secrets-encryption` was turned on later, existing Secrets were
encrypted once they had been rewritten.

With a local AES provider, use 32 byte keys. AES-256 gives a larger safety margin than AES-128
and is what CNSA 2.0 names, see [TLS settings](/guides/tls-settings). The strict profile flags
shorter keys.

## Self-managed distributions

| Installer | Default | How to change it |
| --- | --- | --- |
| kubeadm | Not encrypted | Write the configuration, pass `encryption-provider-config` in `apiServer.extraArgs` and mount the file with `apiServer.extraVolumes`. |
| K3s | Not encrypted | `--secrets-encryption`, with `aescbc` by default or `secretbox` through `--secrets-encryption-provider`, and 32 byte keys. |
| RKE2 | Encrypted with `aescbc` | `--secrets-encryption-provider secretbox` to switch. |
| Talos Linux | Encrypted with `secretbox` | The `KubeEtcdEncryptionConfig` document in Talos 1.14. |
| k0s | Not encrypted, no setting | Write the configuration on every controller and pass it in `spec.api.extraArgs`. k0s runs the API server as the user `kube-apiserver`, which must be able to read the file, for example as its owner with mode 600. With the file owned by root and mode 600, the API server does not start. |

Details and sources are in [control plane settings per distribution](/guides/distributions).

## Managed clusters

| Provider | Default |
| --- | --- |
| [Amazon EKS](https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html) | "default envelope encryption for all Kubernetes API data in EKS clusters running Kubernetes version 1.28 or higher", with KMS v2 and a key owned by AWS unless you bring your own. |
| [Azure AKS](https://learn.microsoft.com/en-us/azure/aks/use-kms-etcd-encryption) | "New clusters that run Kubernetes 1.37 or later always use KMS data encryption." The page describes how to move an existing cluster. |
| [Google GKE](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/encrypting-secrets) | "By default, Google Kubernetes Engine (GKE) encrypts customer content stored at rest, including Secrets." Application-layer secrets encryption with your own Cloud KMS key is an extra layer. |

None of this is visible from inside the cluster, so the checks below say nothing about managed
clusters.

## What the tools here check

| Rule | Checks |
| --- | --- |
| `PQC013` | A `kube-apiserver` container, found by its command, without `--encryption-provider-config`. Static Pods are seen through their mirror Pods, as on kubeadm, RKE2 and Talos clusters. |
| `PQC013` | A k0s `ClusterConfig` given with `-f` whose `spec.api.extraArgs` has no `encryption-provider-config`, and a Talos `KubeEtcdEncryptionConfig` whose first provider is `identity`. CLI only. |
| `PQC013` | An `EncryptionConfiguration` file given with `-f` whose first provider for Secrets is `identity`, or that has no entry for Secrets. CLI only. |
| `PQC013` | With the strict profile, an `aescbc` or `aesgcm` first provider whose first key is shorter than 32 bytes. CLI only. |

The Kyverno policy `pqc-kube-apiserver-encryption-at-rest` is opt-in, in
`policy/kyverno/platform/`. To check the file on a control plane host:

```sh
pqc-check -f /etc/kubernetes/enc/config.yaml
```

Encryption at rest does not cover what leaves the API server: copies of Secrets in Git, in a CI
system or in a backup of the Kubernetes objects themselves need their own protection.

## Related

- [Control plane keys and TLS](/guides/control-plane)
- [Control plane settings per distribution](/guides/distributions)
- [Certificate key choices](/guides/certificate-keys)
