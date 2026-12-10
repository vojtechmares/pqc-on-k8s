---
title: RKE2
topic: Kubernetes distribution
covers: RKE2 server certificates, the service account key, component and kubelet curves, and secrets encryption
lead: >-
  RKE2 gives the cluster ECDSA P-256 CAs and an RSA 2048 service account key, and encrypts Secrets
  with aescbc. Replace the weak key, keep the hybrid key exchange, and consider the encryption
  provider.
rules: [PQC009, PQC012, PQC013]
guides: [distributions, control-plane, secrets-at-rest, certificate-keys, kyverno-policies, cli]
listed-on: [control-plane, distributions, secrets-at-rest]
---

# Introduction

## The issue

RKE2 is built on K3s, and its certificate code is K3s's: the cluster CAs and component
certificates have ECDSA P-256 keys, and the service account key `service.key` is RSA 2048, read at
v1.37.3+rke2r1. There is no setting for the key type. The baseline profile flags the RSA 2048 key,
and the strict profile, which accepts only ECDSA P-384, flags all of them. They are signature keys,
so this is hygiene and preparation rather than a post-quantum fix.

The key exchange is in better shape: RKE2 builds with Go 1.26 or newer and sets no curve list, so
the API server and the kubelets offer `X25519MLKEM768` by default.

Unlike K3s, RKE2 encrypts Secrets unconditionally, with `aescbc` by default, which the Kubernetes
documentation marks "Not recommended due to CBC's vulnerability to padding oracle attacks".

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Replace the service account key

RKE2's [certificate documentation](https://docs.rke2.io/security/certificates) shows how to
rotate the service account key alone. Follow its steps with 4096 in place of 2048, which the
baseline profile accepts:

```sh
mkdir -p /opt/rke2/server/tls
openssl version | grep -qF 'OpenSSL 3' && OPENSSL_GENRSA_FLAGS=-traditional
openssl genrsa ${OPENSSL_GENRSA_FLAGS:-} -out /opt/rke2/server/tls/service.key 4096
# Append the existing key to avoid invalidating current tokens
cat /var/lib/rancher/rke2/server/tls/service.key >> /opt/rke2/server/tls/service.key
rke2 certificate rotate-ca --path=/opt/rke2/server
```

Then restart RKE2 on all servers. The old key stays in the file, and in `/openid/v1/jwks`, so that
existing tokens keep working. Remove it with a later rotation, once its tokens have expired.

## Bring your own CAs

RKE2 accepts your own CA files in `/var/lib/rancher/rke2/server/tls` before the first start, and
`rke2 certificate rotate-ca --path` replaces them later. The example script creates ECDSA P-256
cluster CAs with `openssl ecparam -name prime256v1`. For the strict profile, change the curve to
`secp384r1`. Custom CAs on RKE2 were not tested, so check the result with `pqc-check` before you
rely on it.

## Keep the hybrid key exchange

If a policy requires an explicit curve list, include `4588` (`X25519MLKEM768`). Component flags go
in `/etc/rancher/rke2/config.yaml`, the kubelet's list in a drop-in file in
`/var/lib/rancher/rke2/agent/etc/kubelet.conf.d/`. In the website's tests the API server flag
changed what clients get on port 6443: `23` alone removes the hybrid group, and `4588,23` keeps it.
The kubelet drop-in worked too:

```yaml
# /etc/rancher/rke2/config.yaml
kube-apiserver-arg:
  - "tls-curve-preferences=4588,23"
---
# kubelet.conf.d drop-in
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
tlsCurvePreferences: [4588, 23]
```

## Review secrets encryption

RKE2 generates 32 byte keys, so AES-256. `--secrets-encryption-provider secretbox` switches the
provider, away from CBC, and `rke2 secrets-encrypt` rotates the key. Whichever local provider you
use, its key sits in a file on the control plane host: restrict access to the host and to its
backups.

## Keep it checked

RKE2 runs the control plane as static Pods, so `pqc-check` reads the API server's flags through
its mirror Pod: curve lists and `--encryption-provider-config`. It also checks `kube-root-ca.crt`
and `/openid/v1/jwks`. RKE2's configuration files have no `kind`, so `-f` does not read them.

```sh
pqc-check                           # read-only, the current context
kubectl apply -k policy/kyverno/platform
```

The platform policies check objects in `kube-system`, such as the mirror Pods. Kyverno's Helm chart
leaves that namespace out of admission, so install Kyverno with these values to have them evaluated
there as well:

```yaml
config:
  resourceFiltersExcludeNamespaces: [kube-system]
  webhooks:
    namespaceSelector:
      matchExpressions: []
```
