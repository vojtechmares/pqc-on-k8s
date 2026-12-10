---
title: kubeadm
topic: Control plane
covers: kubeadm clusters, the cluster CAs, the service account key, webhook CAs, component curves and Secrets at rest
lead: >-
  kubeadm creates RSA 2048 keys for the cluster unless told otherwise, and leaves Secrets
  unencrypted in etcd. Choose better keys, plan their rotation, keep the hybrid key exchange
  between components, and encrypt Secrets at rest.
rules: [PQC009, PQC012, PQC013]
guides: [control-plane, distributions, secrets-at-rest, certificate-keys, kyverno-policies, cli]
listed-on: [control-plane, distributions, secrets-at-rest]
---

# Introduction

## The issue

The control plane has its own keys, separate from the certificates your workloads serve. kubeadm
creates the cluster CA, the etcd and front proxy CAs, the component certificates and the service
account signing key `sa.key`, all RSA 2048 unless `encryptionAlgorithm` in `ClusterConfiguration`
says otherwise. These are signature keys: a weak one does not expose recorded traffic, but it is a
key someone could forge with sooner.

The key exchange between components is in better shape. Kubernetes components built with Go 1.24
or newer, from Kubernetes 1.33, offer `X25519MLKEM768` by default, and kubeadm sets no curve list.
A list of your own can take it away, and version skew loses it silently.

Secrets are not encrypted at rest on kubeadm. Every TLS Secret holds a private key, and an etcd
backup kept for years waits for whoever gets hold of it, like recorded traffic.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Set the key algorithm

The [v1beta4 reference](https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/)
lists `RSA-2048` (the default), `RSA-3072`, `RSA-4096`, `ECDSA-P256` and `ECDSA-P384`, which
arrived in kubeadm 1.34. The baseline profile accepts all but an unset field and `RSA-2048`, the
strict profile only `ECDSA-P384`.

```yaml
apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
encryptionAlgorithm: ECDSA-P384
```

The setting applies to keys kubeadm creates. It keeps an existing `sa.key`, and existing CAs keep
their keys until you replace them, so on a running cluster plan the rotation. kubeadm writes
`encryptionAlgorithm: RSA-2048` into `kubeadm-config`. In the website's test, `ECDSA-P384` made all
CAs, certificates, `sa.key` and the JWKS P-384, except the kubelet's self-signed serving certificate,
`/var/lib/kubelet/pki/kubelet.crt`. The kubelet creates that one itself, so it stays RSA 2048.

## Rotate the service account key

`--service-account-key-file` can hold several public keys, which is the way to rotate: add the new
public key, switch `--service-account-signing-key-file` to the new key, and remove the old public
key once the tokens signed with it have expired. Every verifying key is published:

```sh
kubectl get --raw /openid/v1/jwks
```

## Keep the hybrid key exchange

`--tls-curve-preferences` on the API server, controller manager and scheduler, and
`tlsCurvePreferences` in the kubelet configuration, arrived in Kubernetes 1.36 and take Go
`CurveID` numbers. "If empty, the default Go curves will be used", which include `X25519MLKEM768`
(`4588`). A list without `4587`, `4588` or `4589` turns the hybrid key exchange off. If a policy
requires a list, keep `4588` in it, for example `4588,29`. Keep kubectl and the components on
supported versions: per the [Kubernetes blog](https://kubernetes.io/blog/2025/07/18/pqc-in-k8s/),
kubectl 1.33 and an API server 1.32 share no post-quantum group and silently fall back to
classical cryptography.

In the website's tests on Kubernetes 1.37.3, the API server, kubelet, controller manager, scheduler
and etcd negotiated `X25519MLKEM768` by default. `23` as the API server's curve list removed the
hybrid group, and `4588,23` kept it. The kubelet's `tlsCurvePreferences` in `kubelet-config`
behaved the same after `kubeadm upgrade node phase kubelet-config` and a kubelet restart.

## Encrypt Secrets at rest

Write an `EncryptionConfiguration`, preferably with a KMS v2 provider, and `identity` last so
existing Secrets stay readable. Pass it with `encryption-provider-config` in `apiServer.extraArgs`
and mount the file with `apiServer.extraVolumes`. With a local AES provider, use 32 byte keys. Then
rewrite every Secret once, so that they are encrypted too:

```sh
kubectl get secrets --all-namespaces -o json | kubectl replace -f -
```

In the website's test, new Secrets were encrypted once the API server had the configuration, and
existing ones stayed unencrypted until they were rewritten.

## Keep it checked

`pqc-check` reads `kubeadm-config`, `kube-root-ca.crt`, the key set, the curve flags in the static
Pods and `kubelet-config`, whether the API server has `--encryption-provider-config` (the file
itself with `-f`), and the `caBundle` CAs of webhooks and aggregated APIs. Where cert-manager's
cainjector fills a `caBundle`, the CA's key follows the Certificate's `privateKey`.

```sh
pqc-check                           # read-only, the current context
pqc-check -f /etc/kubernetes/enc/config.yaml   # on a control plane host
kubectl apply -k policy/kyverno/platform
```

The platform policies check objects in `kube-system`, such as `kubeadm-config` and the mirror
Pods. Kyverno's Helm chart leaves that namespace out of admission, so install Kyverno with these
values to have them evaluated there as well:

```yaml
config:
  resourceFiltersExcludeNamespaces: [kube-system]
  webhooks:
    namespaceSelector:
      matchExpressions: []
```
