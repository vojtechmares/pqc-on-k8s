---
title: K3s
topic: Kubernetes distribution
covers: K3s server certificates, the service account key, component and kubelet curves, and secrets encryption
lead: >-
  K3s gives the cluster ECDSA P-256 CAs and an RSA 2048 service account key, and leaves Secrets
  unencrypted unless you ask. Replace the weak key, keep the hybrid key exchange, and turn on
  secrets encryption.
rules: [PQC009, PQC012, PQC013]
guides: [distributions, control-plane, secrets-at-rest, certificate-keys, hybrid-key-exchange, cli]
listed-on: [control-plane, distributions, secrets-at-rest]
---

# Introduction

## The issue

K3s creates the cluster CAs and component certificates with ECDSA P-256 keys, and the service
account key `service.key` with RSA 2048, per its
[source](https://github.com/k3s-io/k3s/blob/v1.37.3%2Bk3s1/pkg/daemons/control/deps/deps.go) at
v1.37.3+k3s1. There is no setting for the key type. The baseline profile flags the RSA 2048 key,
and the strict profile, which accepts only ECDSA P-384, flags all of them. They are signature keys,
so this is hygiene and preparation rather than a post-quantum fix.

The key exchange is in better shape: K3s builds with Go 1.26 or newer and sets no curve list, so
the API server and the kubelets offer `X25519MLKEM768` by default.

Secrets are encrypted only with `--secrets-encryption`. Without it, every TLS private key sits in
the datastore as it is. K3s also ships Traefik, which has its own handbook in this series.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Replace the service account key

K3s documents how to rotate the service account key alone. Follow its steps with 4096 in place of
2048, which the baseline profile accepts:

```sh
mkdir -p /opt/k3s/server/tls
openssl version | grep -qF 'OpenSSL 3' && OPENSSL_GENRSA_FLAGS=-traditional
openssl genrsa ${OPENSSL_GENRSA_FLAGS:-} -out /opt/k3s/server/tls/service.key 4096
# Append the existing key to avoid invalidating current tokens
cat /var/lib/rancher/k3s/server/tls/service.key >> /opt/k3s/server/tls/service.key
k3s certificate rotate-ca --path=/opt/k3s/server
```

Then restart K3s on all servers. The old key stays in the file, and in `/openid/v1/jwks`, so that
existing tokens keep working. Remove it with a later rotation, once its tokens have expired.

## Bring your own CAs

K3s accepts your own CA files in `/var/lib/rancher/k3s/server/tls` before the first start, and
`k3s certificate rotate-ca --path` replaces them later. Its example script,
`generate-custom-ca-certs.sh`, creates ECDSA P-256 cluster CAs with
`openssl ecparam -name prime256v1`. For the strict profile, change the curve to `secp384r1`. The
website did not test K3s with P-384 CAs.

## Keep the hybrid key exchange

If a policy requires an explicit curve list, include `4588` (`X25519MLKEM768`). Component flags go
in `/etc/rancher/k3s/config.yaml`, the kubelet's list in a drop-in file in
`/var/lib/rancher/k3s/agent/etc/kubelet.conf.d/`:

```yaml
# /etc/rancher/k3s/config.yaml
kube-apiserver-arg:
  - "tls-curve-preferences=4588,23"
---
# kubelet.conf.d drop-in
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
tlsCurvePreferences: [4588, 23]
```

## Turn on secrets encryption

Start the servers with `--secrets-encryption`: "Secrets-encryption cannot be enabled on an
existing server without restarting it." K3s uses `aescbc` with 32 byte keys by default, or
`secretbox` through `--secrets-encryption-provider`, and `k3s secrets-encrypt` rotates the key.
Then rewrite the existing Secrets, `kubectl get secrets -A -o json | kubectl replace -f -`, so
that they are encrypted too.

## Keep it checked

K3s runs the API server inside its own process, so there is no Pod whose flags the tools could
read, and its configuration files have no `kind`, so `-f` does not read them. On K3s, `pqc-check`
checks the cluster CA in `kube-root-ca.crt` and the service account keys in `/openid/v1/jwks`.

```sh
pqc-check                           # read-only, the current context
```
