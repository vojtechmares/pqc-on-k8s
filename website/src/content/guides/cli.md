---
title: pqc-check, the standalone CLI
description: A single Go binary that scans a cluster or manifest files for weak TLS keys in certificates, Ingresses, Gateways and ingress controller resources, and for service mesh and cluster mesh settings without post-quantum protection, without needing Kyverno.
section: Tools
order: 17
---

## What it does

`pqc-check` applies the same rules as the [Kyverno policies](/guides/kyverno-policies/) to a running
cluster or to manifest files, as one static binary with no cluster side component. It inspects:

- cert-manager `Certificate` resources
- `Ingress`, Gateway API `Gateway`, `ListenerSet`, `HTTPRoute` and `GRPCRoute`
- resources of Traefik, Contour, Kong, Cilium, Pomerium, Citrix, F5 BIG-IP CIS, Avi AKO, Skipper, Istio, Apache APISIX, NGINX Ingress Controller (F5) and Emissary-ingress
- service mesh settings of Istio, Linkerd, Consul and Kuma, see [service mesh mTLS](/guides/service-mesh/)
- encryption between nodes and clusters in Cilium, Calico, Submariner and Skupper, see
  [encryption between nodes and clusters](/guides/node-and-cluster-encryption/)
- `podCertificate` volumes in pods and workloads, see [pod certificates](/guides/pod-certificates/)

Beyond single resources it follows TLS Secret references from the controller specific resources back to
the Certificate that fills them. With `--inspect-secrets` it also reads the certificate in the
Secret itself and checks the real key and signature algorithm. See the
[controller matrix](/guides/controller-matrix/) for what is covered.

## Install

Needs Go 1.27 or newer:

```sh
go install pqc-on-k8s.dev/cli/pqc-check@latest
pqc-check --version
```

Go puts the binary in `$GOBIN`, or in `$HOME/go/bin` when `GOBIN` is not set. To build from a
checkout of this repository instead:

```sh
cd cli
go build -o ../bin/pqc-check ./pqc-check
```

## Use

Scan the cluster in your current kubeconfig context. This is read-only:

```sh
pqc-check
pqc-check --context staging --namespace prod
```

Scan files without a cluster. This is what to use in CI:

```sh
pqc-check -f manifests/                 # a directory, searched recursively
pqc-check -f deploy.yaml -f - < more.yaml
helm template ./chart | pqc-check -f -  # standard input
```

Pick the profile and output:

```sh
pqc-check --profile strict           # only ECDSA P-384 passes
pqc-check -o json | jq '.findings[]'
pqc-check --fail-on warning          # also fail on cert-manager annotations that do nothing
```

### Example output

This is the real output for four of the fixtures in `policy/tests/fixtures`, which is why the exit code is `1`:


```text
pqc-check: 4 manifest objects from 4 path(s), profile baseline

ERROR   PQC001  Certificate pqc-test/cert-no-private-key
        spec.privateKey: RSA 2048 bit key (cert-manager default for unset algorithm and size) is at or below the 2048 bit limit
        fix: use ECDSA with size 384, or RSA with size 4096 (cert-manager accepts RSA sizes 2048, 4096 and 8192)

ERROR   PQC002  Ingress pqc-test/ingress-shim-tls-acme
        cert-manager will create a Certificate with a weak key: RSA 2048 bit key (cert-manager default for unset algorithm and size) is at or below the 2048 bit limit
        fix: set annotations cert-manager.io/private-key-algorithm and cert-manager.io/private-key-size; use ECDSA with size 384, or RSA with size 4096 (cert-manager accepts RSA sizes 2048, 4096 and 8192)

WARNING PQC003  IngressRoute pqc-test/traefik-ingressroute-cert-annotation
        cert-manager does not document reading annotations on IngressRoute, so cert-manager.io/cluster-issuer, cert-manager.io/private-key-algorithm have no effect here
        fix: create a Certificate with the key settings you want and reference its Secret, or put the annotations on an Ingress or Gateway that cert-manager watches

scanned 4 resources (2 Certificate, 1 Ingress, 1 IngressRoute)
2 errors, 1 warnings, 1 info (1 hidden by --min-severity)
```

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `-f <path>` | none | Scan manifest files instead of a cluster. A file, a directory, or `-` for stdin. Repeatable. |
| `--kubeconfig <file>` | `KUBECONFIG` or `~/.kube/config` | Kubeconfig to use. |
| `--context <name>` | current context | Kubeconfig context. |
| `-n`, `--namespace <ns>` | all namespaces | Only scan one namespace. |
| `--profile <name>` | `baseline` | `baseline` flags RSA of 2048 bits or less. `strict` allows only ECDSA P-384. |
| `--inspect-secrets` | off | Read the certificate of Secrets that resources reference, and of the CA and Hubble Secrets of Istio and Cilium. |
| `-o`, `--output <format>` | `text` | `text` or `json`. |
| `--min-severity <level>` | `warning` | Lowest severity printed: `info`, `warning` or `error`. |
| `--fail-on <level>` | `error` | Lowest severity that gives exit code 1: `info`, `warning`, `error` or `none`. |
| `--version` | | Print the version. |

Exit codes: `0` nothing at or above `--fail-on`, `1` findings at or above it, `2` usage or runtime
error. Manifest files that include `Secret` objects are used for reference resolution
automatically, without a flag.

## Rules

| Rule | Severity | Meaning |
| --- | --- | --- |
| `PQC001` | error | A `Certificate` has a weak key. A missing `privateKey` counts as RSA 2048. |
| `PQC002` | error | An Ingress or Gateway that cert-manager acts on will create a Certificate with a weak key. |
| `PQC003` | warning | A `cert-manager.io/` annotation on a resource where cert-manager does not read it. |
| `PQC004` | error | A resource references a Secret whose Certificate or certificate holds a weak key. |
| `PQC005` | error | A referenced Secret holds a certificate signed with SHA-1, MD5 or MD2. |
| `PQC006` | info | A TLS Secret reference could not be resolved. Never treated as fine or weak. |
| `PQC007` | warning | A cert-manager annotation value cannot be parsed, for example a non-numeric size. |
| `PQC008` | warning | Traffic can skip mesh or tunnel encryption: permissive mTLS, a proxy exclusion annotation, or an unencrypted tunnel. |
| `PQC009` | warning | TLS settings rule out the hybrid key exchange: a TLS version below 1.3, or a curve list without a hybrid group. |
| `PQC010` | warning | Encryption between nodes or clusters uses a classical key exchange only, such as WireGuard in Cilium or Calico. |
| `PQC011` | error | Workload certificates get a weak key: Istio's sidecar key settings or a `podCertificate` key type. |

## Permissions

Cluster mode only reads. A minimal ClusterRole, leave out the rules for kinds you do not run:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pqc-check
rules:
  - apiGroups: ["cert-manager.io"]
    resources: ["certificates"]
    verbs: ["get", "list"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses"]
    verbs: ["get", "list"]
  - apiGroups: ["gateway.networking.k8s.io", "gateway.networking.x-k8s.io"]
    resources: ["gateways", "listenersets", "xlistenersets", "httproutes", "grpcroutes"]
    verbs: ["get", "list"]
  - apiGroups: ["traefik.io", "traefik.containo.us", "projectcontour.io", "cilium.io", "ingress.pomerium.io", "citrix.com", "cis.f5.com", "ako.vmware.com", "zalando.org", "networking.istio.io",
                "configuration.konghq.com", "apisix.apache.org", "k8s.nginx.org", "getambassador.io",
                "security.istio.io", "consul.hashicorp.com", "kuma.io", "crd.projectcalico.org", "projectcalico.org", "submariner.io", "skupper.io"]
    resources: ["*"]
    verbs: ["get", "list"]
  # pods and workloads for exclusion annotations and pod certificates, namespaces for
  # Linkerd, configmaps for the cilium-config and Istio mesh configuration
  - apiGroups: [""]
    resources: ["pods", "namespaces", "configmaps"]
    verbs: ["get", "list"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets", "replicasets"]
    verbs: ["get", "list"]
  - apiGroups: ["batch"]
    resources: ["jobs", "cronjobs"]
    verbs: ["get", "list"]
```

ConfigMaps are listed with two selectors only, `metadata.name=cilium-config` and the label
`istio.io/rev`, and of those only `cilium-config` and Istio's mesh configuration are kept. Pods
that a controller owns are dropped while listing, their owner is checked instead.

`--inspect-secrets` needs `get` on `secrets`. Granting that is a real decision: it exposes the
private keys of those Secrets to the identity that holds it. The tool fetches only the Secrets
that resources reference, and the fixed-name Secrets of Istio's CA and of Cilium's Hubble and
Cluster Mesh, by name. It never lists Secrets, reads only the certificate (`tls.crt`, or
`ca-cert.pem` for Istio's CA), and does not log or keep private keys. Prefer a Role in the namespaces you care about over a ClusterRole. A kind that
fails to list, for example because of missing permissions, produces a note and the scan
continues.

## CI

```yaml
- name: Check TLS keys
  run: |
    helm template ./chart | pqc-check -f - --fail-on error
```

## Limits

- Hybrid key exchange settings are checked only for the meshes on the
  [service mesh](/guides/service-mesh/) page, and only where a resource rules it out. Ingress
  controllers are not checked. Use [`openssl s_client`](/guides/hybrid-key-exchange/) to test
  what an endpoint serves.
- Istio's workload key settings are read from the mesh configuration only. A pod's
  `proxy.istio.io/config` annotation or a `ProxyConfig` can override them.
- Linkerd's certificates are not checked, because Linkerd requires ECDSA P-256.
- The Secret namespace for Istio `credentialName` is not stated by the resource, see the
  [controller matrix](/guides/controller-matrix/#resolving-references-and-where-it-cannot).
- Only the leaf certificate, the first in `tls.crt`, is checked.
