---
title: Control plane keys and TLS
description: The keys kubeadm, K3s, RKE2, Talos and k0s create for the cluster, the service account signing key, webhook and aggregated API CAs, and component curves.
section: Hardening
order: 8
---

## The short answer

The control plane has its own keys, separate from the certificates your workloads serve:

- **The installer** creates the cluster CAs, the component certificates and the service account
  signing key. kubeadm uses RSA 2048 unless `encryptionAlgorithm` says otherwise. K3s, RKE2,
  Talos Linux and k0s have no setting for it, see the table below.
- **Service account tokens** are signed with a key that the API server publishes at
  `/openid/v1/jwks`.
- **Webhooks and aggregated APIs** are reached over TLS, with a CA that each component brings in
  its `caBundle`.
- **Key exchange.** Kubernetes components built with Go 1.24 or newer, from Kubernetes 1.33,
  offer `X25519MLKEM768` by default. A curve list in a flag or a config file can take it away.

These are signature keys, except the last point. A weak one does not expose recorded traffic, but
it is a key that someone could forge with later, so the same rules apply as for
[certificate keys](/guides/certificate-keys).

| Installer | Cluster CAs | Service account key | To change the key type |
| --- | --- | --- | --- |
| kubeadm | RSA 2048 | RSA 2048 | `encryptionAlgorithm`, below |
| K3s and RKE2 | ECDSA P-256 | RSA 2048 | Your own CA files, and a documented rotation of the service account key |
| Talos Linux | ECDSA P-256 | RSA 4096 | Your own CAs and key in the machine configuration |
| k0s | RSA 2048 | RSA 2048 | Your own CA and key files before the first start |

How to change them, and where each installer sets component flags, kubelet settings and
encryption at rest, is in [control plane settings per distribution](/guides/distributions).

## kubeadm's key algorithm

`ClusterConfiguration` has an `encryptionAlgorithm` field. The
[kubeadm v1beta4 reference](https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/)
lists `RSA-2048` (the default), `RSA-3072`, `RSA-4096`, `ECDSA-P256` and `ECDSA-P384`.
`ECDSA-P384` arrived in kubeadm 1.34. kubeadm uses the setting for the cluster CA, the etcd and
front proxy CAs, the API server, kubelet client, etcd and front proxy certificates, and the
service account key `sa.key`.

```yaml
apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
encryptionAlgorithm: ECDSA-P384
```

The setting applies to keys kubeadm creates. kubeadm keeps an existing `sa.key`, and existing CAs
and certificates keep their keys until you replace them, so changing the field on a running
cluster needs a planned rotation. kubeadm stores the configuration in the ConfigMap
`kubeadm-config` in `kube-system`, which is where the checks read it.

The kubelet's self-signed serving certificate, `/var/lib/kubelet/pki/kubelet.crt`, is not one of
these. The kubelet creates it itself, so it stays RSA 2048 even with `ECDSA-P384`.

| Profile | Accepts |
| --- | --- |
| Baseline | Everything except an unset field and `RSA-2048`. |
| Strict | Only `ECDSA-P384`. |

## The service account signing key

The API server signs service account tokens with `--service-account-signing-key-file`. The
[kube-apiserver reference](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/)
describes `--service-account-key-file` as a "File containing PEM-encoded x509 RSA or ECDSA private
or public keys, used to verify ServiceAccount tokens. The specified file can contain multiple
keys". That is the way to rotate: add the new public key, switch the signing key, and remove the
old public key once the tokens signed with it have expired.
`--service-account-signing-endpoint` hands signing to an external signer instead.

Every key that verifies tokens is published as a JSON Web Key Set:

```sh
kubectl get --raw /openid/v1/jwks
```

On a managed cluster the provider owns this key. You can still read the key set and see what it
uses.

## Webhook and aggregated API CAs

The API server calls admission webhooks, aggregated APIs (`APIService`) and CRD conversion
webhooks over TLS. Each names the CA to trust in `caBundle`, a "PEM-encoded (field value is Base64
encoded) CA bundle for validating the webhook's server certificate", as the
[admission webhook documentation](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)
puts it.

These CAs come from the components themselves, from their Helm charts, or from cert-manager's
cainjector, which fills `caBundle` from a Certificate or Secret named in the annotations
`cert-manager.io/inject-ca-from` and `cert-manager.io/inject-ca-from-secret`, see the
[annotation reference](https://cert-manager.io/docs/reference/annotations/). With cert-manager,
the CA's key follows the `privateKey` of that Certificate, so the
[certificate key choices](/guides/certificate-keys) apply. I did not check which key type each
project uses when it creates its own webhook CA. `pqc-check` reads every bundle and tells you.

## Curve settings

Kubernetes 1.36 added `--tls-curve-preferences` to kube-apiserver, kube-controller-manager and
kube-scheduler, and `tlsCurvePreferences` to the kubelet configuration. Both take numeric Go
`CurveID` values. The reference says "If empty, the default Go curves will be used", and Go's
defaults include `X25519MLKEM768` (`4588`) from Go 1.24. A list replaces the defaults, so a list
without `4587`, `4588` or `4589` turns the hybrid key exchange off for that server.

```text
--tls-curve-preferences=4588,29
```

None of the installers on the [distribution page](/guides/distributions) sets a list, so the
Go defaults apply unless you add one. That page shows where each one takes the flags and the
kubelet configuration. On K3s the flag does not change the port that clients connect to, so check
the distribution page before you rely on it there.

The [Kubernetes blog](https://kubernetes.io/blog/2025/07/18/pqc-in-k8s/) also warns about version
skew. Its example is kubectl 1.33, built with Go 1.24, and an API server 1.32, built with Go 1.23:
they share no post-quantum group, so the connection would "downgrade to classical cryptography,
silently losing the PQC protection". Keep the client tools and the components on supported
versions.

## What the tools here check

| Rule | Checks |
| --- | --- |
| `PQC012` | kubeadm's `encryptionAlgorithm` in `kubeadm-config`, or in a `ClusterConfiguration` file. |
| `PQC012` | The cluster CA in the `kube-root-ca.crt` ConfigMap in `kube-system`, which pods use to verify the API server. Every distribution has it. CLI only. |
| `PQC012` | The CAs in a Talos machine configuration given with `-f`. CLI only. |
| `PQC012` | The service account issuer keys from `/openid/v1/jwks`, or from a saved copy given with `-f`. CLI only. |
| `PQC012` | The CA keys in the `caBundle` of `ValidatingWebhookConfiguration`, `MutatingWebhookConfiguration`, `APIService` and CRDs with a conversion webhook. CLI only. |
| `PQC009` | `--tls-curve-preferences` on a container, and `tlsCurvePreferences` in `kubelet-config`, in k0s's `worker-config` ConfigMaps or in a `KubeletConfiguration` file, without a hybrid group. With `-f`, also in k0s's `ClusterConfig` and Talos's configuration. |

The Kyverno policies for the kubeadm and curve checks are opt-in, in `policy/kyverno/platform/`,
see [Kyverno policies](/guides/kyverno-policies#platform-cloud-database-and-gateway-checks).
Managed clusters do not show kubeadm's ConfigMaps or the control plane Pods, so only the key set,
`kube-root-ca.crt` and the CA bundles are checked there. What the tools see on K3s, RKE2, Talos
Linux and k0s is in the [distribution page](/guides/distributions).

## Related

- [Control plane settings per distribution](/guides/distributions)
- [Secrets at rest](/guides/secrets-at-rest)
- [Certificate key choices](/guides/certificate-keys)
- [Pod certificates](/guides/pod-certificates)
