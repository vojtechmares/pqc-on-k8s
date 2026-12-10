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
existing tokens keep working. Remove it with a later rotation. The website's test with 4096 bits
signed new tokens with the new key, and old tokens still worked.

## Bring your own CAs

K3s accepts your own CA files in `/var/lib/rancher/k3s/server/tls` before the first start, and
`k3s certificate rotate-ca --path` replaces them later. Its example script makes an RSA 4096 root
and intermediate CA. For the strict profile, make all of them P-384 with
`openssl ecparam -name secp384r1 -genkey -noout`: with only the cluster CAs changed, the RSA 4096
chain stays in `kube-root-ca.crt`, and the strict profile flags it. The website's all-P-384 test
passed. The serving certificate on port 6443 stays ECDSA P-256.

## Keep the hybrid key exchange

K3s's API server and kubelet negotiate `X25519MLKEM768` by default. A `kube-apiserver-arg`
`tls-curve-preferences` does not change that for clients: they connect to port 6443, and the flag
changed only the internal listener on port 6444. Port 6443 kept Go's defaults in the website's
tests. The kubelet's list goes in a drop-in file in `/var/lib/rancher/k3s/agent/etc/kubelet.conf.d/`:

```yaml
# kubelet.conf.d drop-in
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
tlsCurvePreferences: [4588, 23]   # 23 alone removes the hybrid group
```

## Turn on secrets encryption

Start the servers with `--secrets-encryption`: "Secrets-encryption cannot be enabled on an
existing server without restarting it." K3s uses `aescbc` with 32 byte keys by default, or
`secretbox` through `--secrets-encryption-provider`, and `k3s secrets-encrypt` rotates the key.
Then rewrite the existing Secrets, `kubectl get secrets -A -o json | kubectl replace -f -`, so
that they are encrypted too. In the website's test, new Secrets were encrypted at once, and
existing ones after the rewrite.

## Keep it checked

K3s runs the API server inside its own process, so there is no Pod whose flags the tools could
read, and its configuration files have no `kind`, so `-f` does not read them. On K3s, `pqc-check`
checks the cluster CA in `kube-root-ca.crt` and the service account keys in `/openid/v1/jwks`.

```sh
pqc-check                           # read-only, the current context
```
