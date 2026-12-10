---
title: k0s
topic: Kubernetes distribution
covers: k0s certificates and CAs, the service account key, worker profiles and encryption at rest
lead: >-
  k0s creates every cluster key as RSA 2048 and has no setting for encryption at rest. Place your
  own CA and service account key before the first start, and write the encryption configuration
  yourself.
rules: [PQC009, PQC012, PQC013]
guides: [distributions, control-plane, secrets-at-rest, certificate-keys, kyverno-policies, cli]
listed-on: [control-plane, distributions, secrets-at-rest]
---

# Introduction

## The issue

Everything k0s creates is RSA 2048. It issues its CAs and certificates with cfssl, set to RSA and
2048 bits, and generates the service account key with 2048 bits, per
[`manager.go`](https://github.com/k0sproject/k0s/blob/v1.37.3%2Bk0s.0/pkg/certificate/manager.go)
at v1.37.3+k0s.0. There is no setting for the key type, and the baseline profile flags every one.
They are signature keys, so this is hygiene and preparation rather than a post-quantum fix.

The key exchange is in better shape. k0s sets `--tls-min-version=VersionTLS12` and a list of TLS
1.2 cipher suites on the API server and in the kubelet's default worker profile, but no curve
list, so TLS 1.3 and `X25519MLKEM768` remain available.

k0s has no setting for encryption at rest, and no k0s documentation on it was found. Without it,
every TLS private key sits in the datastore as it is.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Place your own keys first

k0s documents [pre-generated CAs](https://docs.k0sproject.io/v1.37.3+k0s.0/custom-ca/): "just put
files to the `<data-dir>/pki` and `<data-dir>/pki/etcd`" before the first start. It keeps existing
CA and service account key files without checking their type, so create `ca.key`, `sa.key` and the
etcd CA with the type you want instead of the `openssl genrsa ... 2048` in its example. The
certificates k0s issues from those CAs still get RSA 2048 keys. Custom CAs on k0s were not tested.

## Plan rotation by hand

"Replacing them is a manual process, as k0s currently lacks automation for CA renewal", see
[replacing the CAs](https://docs.k0sproject.io/v1.37.3+k0s.0/troubleshooting/certificate-authorities/).
The documented steps delete the CA and service account key, let k0s regenerate them, copy them to
the other controllers and rejoin the workers. k0s regenerates RSA 2048 keys, so put your own files
in place instead.

## Encrypt Secrets at rest

Write an `EncryptionConfiguration` to the same path on every controller, preferably with a KMS v2
provider and `identity` last, and pass it to the API server. With dynamic configuration,
`spec.api` is not reconciled from the cluster, so this stays in `k0s.yaml` on each controller:

```yaml
spec:
  api:
    extraArgs:
      encryption-provider-config: /etc/k0s/encryption-config.yaml
```

The API server runs as the system user `kube-apiserver`, and that user must be able to read the
file. In the website's test, with the file owned by root and mode 600 the API server did not start.
Owned by `kube-apiserver` with mode 600, it started and new Secrets were encrypted. Then rewrite the
existing Secrets, `kubectl get secrets -A -o json | kubectl replace -f -`, so that they are
encrypted too.

## Keep the hybrid key exchange

Leave the curves unset unless a policy requires a list. Then include `4588` (`X25519MLKEM768`).
Kubelet settings go in a worker profile, component flags in `spec.api.extraArgs`,
`spec.controllerManager.extraArgs` and `spec.scheduler.extraArgs`. `tls-curve-preferences: "23"`
in `spec.api.extraArgs` removes the hybrid group. The worker profile below was tested with
`name: default`. k0s wrote it into the ConfigMap `worker-config-default-1.37`. The kubelet reads its
profile when it starts, so restart the worker after the ConfigMap changes. On a controller that also
runs a worker, restart the k0s service.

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

## Keep it checked

k0s runs the API server as a process, not a Pod. `pqc-check` reads the worker profile ConfigMaps
`worker-config-<profile>-<version>` for the kubelet's curves, and with `-f` reads `k0s.yaml` for the
component flags, the worker profiles and encryption at rest.

```sh
pqc-check                           # read-only, the current context
pqc-check -f /etc/k0s/k0s.yaml      # on a controller
```

Kyverno's platform policies check the worker profile ConfigMaps and the other objects in
`kube-system`. Apply them with `kubectl apply -k policy/kyverno/platform`. Kyverno's Helm chart
leaves `kube-system` out of admission, so install Kyverno with these values to have the policies
evaluated there as well:

```yaml
config:
  resourceFiltersExcludeNamespaces: [kube-system]
  webhooks:
    namespaceSelector:
      matchExpressions: []
```
