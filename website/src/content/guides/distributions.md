---
title: Control plane settings per distribution
description: What kubeadm, K3s, RKE2, Talos Linux and k0s create and set by default for control plane keys, TLS and Secrets encryption, how to change each, and what pqc-check can see on each.
section: Hardening
order: 9
---

## Overview

The [control plane guide](/guides/control-plane/) explains which keys and settings matter. Where
you change them depends on the installer. I read each one's source and documentation on
8 December 2026, at the versions in the table, and did not install any of them.

| Installer | Version read | Cluster CAs | Service account key | Setting for the key type | Secrets at rest by default |
| --- | --- | --- | --- | --- | --- |
| kubeadm | 1.37 | RSA 2048 | RSA 2048 | `encryptionAlgorithm` | Not encrypted |
| K3s | v1.37.3+k3s1 | ECDSA P-256 | RSA 2048 | None, bring your own | Not encrypted |
| RKE2 | v1.37.3+rke2r1 | ECDSA P-256 | RSA 2048 | None, bring your own | Encrypted, `aescbc` |
| Talos Linux | v1.14.7 | ECDSA P-256 | RSA 4096 | None, bring your own | Encrypted, `secretbox` |
| k0s | v1.37.3+k0s.0 | RSA 2048 | RSA 2048 | None, bring your own | Not encrypted, no setting |

The baseline profile flags every RSA 2048 key in this table. The strict profile accepts only ECDSA
P-384, which no installer creates by default.

None of them sets a curve list for Kubernetes components, and all of them build with Go 1.26 or
newer, so the API server and the kubelets offer `X25519MLKEM768` by default. Some set a minimum
TLS version or TLS 1.2 cipher suites. Neither removes the hybrid key exchange, which is part of
TLS 1.3.

| | Cluster CA key | Service account key | Curve flags | Kubelet curves | Encryption at rest |
| --- | --- | --- | --- | --- | --- |
| kubeadm | `kube-root-ca.crt`, `kubeadm-config` | `/openid/v1/jwks` | API server Pod | `kubelet-config` | API server Pod |
| K3s | `kube-root-ca.crt` | `/openid/v1/jwks` | Not visible | Not visible | Not visible |
| RKE2 | `kube-root-ca.crt` | `/openid/v1/jwks` | API server Pod | Not visible | API server Pod |
| Talos Linux | `kube-root-ca.crt`, config file | `/openid/v1/jwks` | API server Pod, config file | Config file | Always on; the 1.14 config file |
| k0s | `kube-root-ca.crt` | `/openid/v1/jwks` | `k0s.yaml` | `worker-config` ConfigMaps, `k0s.yaml` | `k0s.yaml` |

That second table is what `pqc-check` reads on each. "Config file" and `k0s.yaml` mean a file
given with `-f`. "Not visible" means the setting lives in a file on the node that the tool cannot
read and has no format it recognises.

## kubeadm

kubeadm's `encryptionAlgorithm` sets the key type of everything it creates, see
[kubeadm's key algorithm](/guides/control-plane/#kubeadms-key-algorithm). Component flags go in
`ClusterConfiguration` under `apiServer`, `controllerManager` and `scheduler` `extraArgs`, and
kubelet settings in a `KubeletConfiguration`, which kubeadm keeps in the `kubelet-config`
ConfigMap. Encryption at rest is yours to set up, see [Secrets at rest](/guides/secrets-at-rest/).

## K3s and RKE2

RKE2 is built on K3s, and its certificate code is K3s's. What differs is how the control plane
runs and the encryption default.

### Keys

The cluster CAs and the component certificates have ECDSA P-256 keys: K3s creates them with
Rancher's `dynamiclistener`, whose `MakeEllipticPrivateKeyPEM` calls
`ecdsa.GenerateKey(elliptic.P256(), ...)`. The service account key `service.key` is RSA 2048:
[`deps.go`](https://github.com/k3s-io/k3s/blob/v1.37.3%2Bk3s1/pkg/daemons/control/deps/deps.go)
creates it with the same package's `NewPrivateKey`, which uses `rsaKeySize = 2048`.
The [K3s certificate documentation](https://docs.k3s.io/cli/certificate) says: "The
service-account issuer key is an RSA private key used to sign service-account tokens." There is
no setting for the key type.

### Change the keys

**Service account key.** Both document how to rotate it alone. Follow their steps with 4096 in
place of 2048, which the baseline profile accepts:

```sh
mkdir -p /opt/k3s/server/tls
openssl version | grep -qF 'OpenSSL 3' && OPENSSL_GENRSA_FLAGS=-traditional
openssl genrsa ${OPENSSL_GENRSA_FLAGS:-} -out /opt/k3s/server/tls/service.key 4096
# Append the existing key to avoid invalidating current tokens
cat /var/lib/rancher/k3s/server/tls/service.key >> /opt/k3s/server/tls/service.key
k3s certificate rotate-ca --path=/opt/k3s/server
```

Then restart K3s on all servers. For RKE2, replace `k3s` with `rke2` in the commands and paths, as
its [certificate documentation](https://docs.rke2.io/security/certificates) shows. The old key
stays in the file, and in `/openid/v1/jwks`, so that existing tokens keep working. Remove it with
a later rotation, once the tokens it signed have expired.

**Cluster CAs.** Both accept your own CA files in `/var/lib/rancher/k3s/server/tls` (or
`/var/lib/rancher/rke2/server/tls`) before the first start, and `certificate rotate-ca --path`
replaces them later, without disruption while the root CA stays the same. Their example script,
[`generate-custom-ca-certs.sh`](https://github.com/k3s-io/k3s/blob/v1.37.3%2Bk3s1/contrib/util/generate-custom-ca-certs.sh),
creates an RSA 4096 root and intermediate, ECDSA P-256 cluster CAs with
`openssl ecparam -name prime256v1`, and an RSA 2048 `service.key`. For the strict profile, change
the curve to `secp384r1`. I did not test K3s or RKE2 with P-384 CAs.

### TLS and curves

Component flags go in `/etc/rancher/k3s/config.yaml`, or a file in `config.yaml.d/` (RKE2:
`/etc/rancher/rke2/`), as `kube-apiserver-arg`, `kube-controller-manager-arg` and
`kube-scheduler-arg`. If a policy requires an explicit curve list, include `4588`:

```yaml
kube-apiserver-arg:
  - "tls-curve-preferences=4588,23"
```

The kubelet has no curve flag, only `tlsCurvePreferences` in its configuration file. Both
recommend a drop-in file in `/var/lib/rancher/k3s/agent/etc/kubelet.conf.d/` (RKE2:
`/var/lib/rancher/rke2/agent/etc/kubelet.conf.d/`), see
[K3s configuration](https://docs.k3s.io/installation/configuration) and
[RKE2 configuration](https://docs.rke2.io/install/configuration):

```yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
tlsCurvePreferences: [4588, 23]
```

K3s sets a default list of TLS 1.2 cipher suites for the API server when `tls-cipher-suites` is
not given, all ECDHE with AES-GCM or ChaCha20, and no curve list.

### Encryption at rest

K3s encrypts Secrets only with `--secrets-encryption`: "Secrets-encryption cannot be enabled on
an existing server without restarting it", see
[K3s secrets encryption](https://docs.k3s.io/security/secrets-encryption). RKE2 turns it on
unconditionally. When you turn it on later, rewrite the existing Secrets so that they are
encrypted too, see [Secrets at rest](/guides/secrets-at-rest/). Both default to `aescbc`, offer `secretbox` with `--secrets-encryption-provider`,
and generate 32 byte keys, so AES-256. The `secrets-encrypt` subcommand rotates the key.

### What pqc-check sees

RKE2 runs the control plane as static Pods, written to `/var/lib/rancher/rke2/agent/pod-manifests/`,
so the API server's flags are visible through its mirror Pod. K3s runs "many components inside of
a single process", as its [README](https://github.com/k3s-io/k3s/blob/v1.37.3%2Bk3s1/README.md)
puts it, the API server among them, so there is no Pod to read. On both, the CA and the service
account key are checked. K3s and RKE2 configuration files have no `kind`, so `-f` does not read
them.

## Talos Linux

### Keys

Talos generates the Kubernetes, aggregator and etcd CAs with ECDSA P-256, see
[`ca.go`](https://github.com/siderolabs/talos/blob/v1.14.7/pkg/machinery/config/generate/secrets/ca.go),
and the Talos API CA with Ed25519. The service account key is RSA 4096. The code explains why:
"RSA is the default since Talos 1.7, because some external systems (e.g., AWS IAM roles for
service accounts) do not accept ECDSA signed tokens." `talosctl gen config` has no option for any
of the key types.

### Change the keys

The CAs and the service account key are part of the machine configuration, so you can generate
them yourself before the cluster is created. In Talos 1.14 they are the documents
`KubeAPIServerCAConfig` and `KubeAggregatorCAConfig` (`issuingCA` and `acceptedCAs`) and
`KubeServiceAccountConfig`. Older configurations use `cluster.ca`, `cluster.aggregatorCA`,
`cluster.etcd.ca` and `cluster.serviceAccount`. Talos reads RSA, ECDSA and Ed25519 keys. I did not
test it with P-384.

[`talosctl rotate-ca`](https://docs.siderolabs.com/talos/v1.14/security/ca-rotation) rotates the
Talos API CA and the Kubernetes API CA: "The automated process only rotates Kubernetes API CA,
used by the `kube-apiserver`, `kubelet`, etc. Other Kubernetes secrets might need to be rotated
manually as required." The page does not mention the service account key.

### TLS and curves

Talos sets `--tls-min-version=VersionTLS13` on the API server, the controller manager and the
scheduler, and `tlsMinVersion: VersionTLS13` on the kubelet, and you cannot lower it for the API
server. It sets no curve list. In Talos 1.14, component flags go in the `extraArgs` of the
[`KubeAPIServerConfig`](https://docs.siderolabs.com/talos/v1.14/reference/configuration/kubernetes/kubeapiserverconfig),
`KubeControllerManagerConfig` and `KubeSchedulerConfig` documents, and kubelet settings in
[`KubeletConfig`](https://docs.siderolabs.com/talos/v1.14/reference/configuration/kubernetes/kubeletconfig)
`config`:

```yaml
apiVersion: v1alpha1
kind: KubeletConfig
config:
  tlsCurvePreferences: [4588, 23]
```

Older configurations use `cluster.apiServer.extraArgs` and `machine.kubelet.extraConfig`, which
Talos 1.14 deprecates.

### Encryption at rest

On by default. `talosctl gen config` generates a 32 byte `secretbox` key, and Talos writes the
`EncryptionConfiguration` itself with `secretbox` first and `identity` last. You cannot override
`--encryption-provider-config`. Talos 1.14 deprecates `cluster.secretboxEncryptionSecret` in
favour of the
[`KubeEtcdEncryptionConfig`](https://docs.siderolabs.com/talos/v1.14/reference/configuration/kubernetes/kubeetcdencryptionconfig)
document, which holds a full `EncryptionConfiguration`. Talos's disk encryption with a network KMS
is a different feature: it protects the disks, not the Kubernetes Secrets.

### What pqc-check sees

Talos runs the control plane as static Pods, whose mirror Pods are visible. The API server's
command is `/usr/local/bin/kube-apiserver`. With `-f`, `pqc-check` also reads the machine
configuration that `talosctl gen config` writes, in both formats:

```sh
pqc-check -f controlplane.yaml
```

## k0s

### Keys

Everything is RSA 2048. k0s creates its CAs and certificates with cfssl and sets
`req.KeyRequest.A = "rsa"` and `req.KeyRequest.S = 2048`, and the service account key with
`rsa.GenerateKey` and 2048 bits, see
[`manager.go`](https://github.com/k0sproject/k0s/blob/v1.37.3%2Bk0s.0/pkg/certificate/manager.go).
There is no setting for the key type.

### Change the keys

k0s documents
[pre-generated CAs](https://docs.k0sproject.io/v1.37.3+k0s.0/custom-ca/): "To make it work, just
put files to the `<data-dir>/pki` and `<data-dir>/pki/etcd`" before the first start. Its example
uses `openssl genrsa ... 2048`. k0s keeps existing CA and service account key files without
checking their type, so you can create `ca.key`, `sa.key` and the etcd CA with the type you want
instead. The certificates k0s issues from those CAs still get RSA 2048 keys. I did not test k0s
with ECDSA CAs.

Rotation is manual: "Replacing them is a manual process, as k0s currently lacks automation for CA
renewal", see [replacing the CAs](https://docs.k0sproject.io/v1.37.3+k0s.0/troubleshooting/certificate-authorities/).
The documented steps delete the CA and service account key, let k0s regenerate them, copy them to
the other controllers and rejoin the workers. k0s regenerates RSA 2048 keys, so put your own files
in place instead.

### TLS and curves

k0s sets `--tls-min-version=VersionTLS12` and a list of TLS 1.2 cipher suites on the API server,
and the same in the kubelet's default worker profile. TLS 1.3 and the hybrid key exchange remain
available. Component flags go in the
[ClusterConfig](https://docs.k0sproject.io/v1.37.3+k0s.0/configuration/), `k0s.yaml`, as
`spec.api.extraArgs`, `spec.controllerManager.extraArgs` and `spec.scheduler.extraArgs`, and
kubelet settings in a worker profile:

```yaml
apiVersion: k0s.k0sproject.io/v1beta1
kind: ClusterConfig
metadata:
  name: k0s
spec:
  workerProfiles:
    - name: default
      values:
        tlsCurvePreferences: [4588, 23]
```

With dynamic configuration, "All the configuration options EXCEPT options under `spec.api` and
`spec.storage` are dynamically reconciled", see
[dynamic configuration](https://docs.k0sproject.io/v1.37.3+k0s.0/dynamic-configuration/), so API
server flags stay in the file on each controller.

### Encryption at rest

k0s has no setting for it, and I found no k0s documentation on it. Write an
`EncryptionConfiguration` to the same path on every controller and pass it to the API server:

```yaml
spec:
  api:
    extraArgs:
      encryption-provider-config: /etc/k0s/encryption-config.yaml
```

### What pqc-check sees

k0s runs the API server as a process it supervises, not as a Pod. It keeps the worker profiles in
ConfigMaps named `worker-config-<profile>-<version>` in `kube-system`, which `pqc-check` reads for
the kubelet's curve list. With `-f`, it reads `k0s.yaml` for the component flags, the worker
profiles and encryption at rest. The copy of the ClusterConfig that k0s keeps in the cluster has
no `spec.api`, so encryption at rest is judged from the file only.

## Related

- [Control plane keys and TLS](/guides/control-plane/)
- [Secrets at rest](/guides/secrets-at-rest/)
- [pqc-check CLI](/guides/cli/)
