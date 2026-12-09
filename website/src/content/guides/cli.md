---
title: pqc-check, the standalone CLI
description: A single Go binary that scans a cluster or manifest files for weak TLS keys and for TLS settings without post-quantum protection, without needing Kyverno.
section: Tools
order: 17
---

## What it does

`pqc-check` applies the same rules as the [Kyverno policies](/guides/kyverno-policies) to a running
cluster or to manifest files, as one static binary with no cluster side component. It inspects:

- cert-manager `Certificate` resources
- `Ingress`, Gateway API `Gateway`, `ListenerSet`, `HTTPRoute` and `GRPCRoute`
- resources of Traefik, Contour, Kong, Cilium, Pomerium, Citrix, F5 BIG-IP CIS, Avi AKO, Skipper, Istio, Apache APISIX, NGINX Ingress Controller (F5) and Emissary-ingress
- service mesh settings of Istio, Linkerd, Consul and Kuma, see [service mesh mTLS](/guides/service-mesh)
- encryption between nodes and clusters in Cilium, Calico, Submariner and Skupper, see
  [encryption between nodes and clusters](/guides/node-and-cluster-encryption)
- `podCertificate` volumes in pods and workloads, see [pod certificates](/guides/pod-certificates)
- the control plane: the cluster CA, kubeadm's key algorithm, the service account issuer keys, the
  CAs of webhooks and aggregated APIs, and curve settings, on kubeadm, K3s, RKE2, Talos Linux and
  k0s, see [control plane keys](/guides/control-plane) and
  [settings per distribution](/guides/distributions)
- whether the API server encrypts Secrets at rest, see [Secrets at rest](/guides/secrets-at-rest)
- TLS security policies of AWS load balancers, see [cloud load balancers](/guides/cloud-load-balancers)
- TLS settings of CloudNativePG, Strimzi and RabbitMQ, see
  [databases and message brokers](/guides/databases-and-brokers)
- TLS from clients and to backends in Envoy Gateway and Traefik, see [backend TLS](/guides/backend-tls)
- the keys that Kyverno and Sigstore policy-controller verify image signatures with, see
  [image signing keys](/guides/image-signing)

Beyond single resources it follows TLS Secret references from the controller specific resources back to
the Certificate that fills them. With `--inspect-secrets` it also reads the certificate in the
Secret itself and checks the real key and signature algorithm. See the
[controller matrix](/guides/controller-matrix) for what is covered.

The [agent skill](/guides/agent-skill) applies the same rules from inside a coding agent, with
kubectl, jq and openssl, and goes on to fix what it finds with your approval.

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

Besides Kubernetes manifests, `-f` reads kubeadm's `ClusterConfiguration`, a
`KubeletConfiguration` and an `EncryptionConfiguration` file, k0s's `ClusterConfig`
(`k0s.yaml`), a Talos machine configuration in the v1alpha1 format or as Talos 1.14 documents,
and a saved copy of the service account issuer keys from `/openid/v1/jwks`:

```sh
kubectl get --raw /openid/v1/jwks > jwks.json
pqc-check -f jwks.json -f /etc/kubernetes/enc/config.yaml
pqc-check -f controlplane.yaml   # Talos
pqc-check -f /etc/k0s/k0s.yaml   # k0s
```

K3s and RKE2 configuration files have no `kind`, so they are not read.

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
| `PQC009` | warning | TLS settings rule out the hybrid key exchange: a TLS version below 1.3, a curve or group list without a hybrid group, or a load balancer security policy without post-quantum key exchange. |
| `PQC010` | warning | Encryption between nodes or clusters uses a classical key exchange only, such as WireGuard in Cilium or Calico. |
| `PQC011` | error | Workload certificates get a weak key: Istio's sidecar key settings or a `podCertificate` key type. |
| `PQC012` | error | A cluster key is weak: kubeadm's key algorithm, a service account issuer key, or the CA of a webhook or aggregated API. |
| `PQC013` | warning | Secrets are not encrypted at rest, or, with the strict profile, with an AES key shorter than 256 bits. |
| `PQC014` | error | Image signatures are verified with a weak key. |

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
  # pods and workloads for exclusion annotations, pod certificates and control plane flags,
  # namespaces for Linkerd, configmaps for the cilium-config, Istio mesh and kubeadm
  # configuration, services for AWS load balancers
  - apiGroups: [""]
    resources: ["pods", "namespaces", "configmaps", "services"]
    verbs: ["get", "list"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets", "replicasets"]
    verbs: ["get", "list"]
  - apiGroups: ["batch"]
    resources: ["jobs", "cronjobs"]
    verbs: ["get", "list"]
  # CAs of webhooks, aggregated APIs and conversion webhooks
  - apiGroups: ["admissionregistration.k8s.io"]
    resources: ["validatingwebhookconfigurations", "mutatingwebhookconfigurations"]
    verbs: ["get", "list"]
  - apiGroups: ["apiregistration.k8s.io"]
    resources: ["apiservices"]
    verbs: ["get", "list"]
  - apiGroups: ["apiextensions.k8s.io"]
    resources: ["customresourcedefinitions"]
    verbs: ["get", "list"]
  # image signing keys
  - apiGroups: ["policies.kyverno.io"]
    resources: ["imagevalidatingpolicies", "namespacedimagevalidatingpolicies"]
    verbs: ["get", "list"]
  - apiGroups: ["kyverno.io"]
    resources: ["clusterpolicies", "policies"]
    verbs: ["get", "list"]
  - apiGroups: ["policy.sigstore.dev"]
    resources: ["clusterimagepolicies"]
    verbs: ["get", "list"]
  # load balancers, databases, brokers and gateways
  - apiGroups: ["elbv2.k8s.aws"]
    resources: ["ingressclassparams"]
    verbs: ["get", "list"]
  - apiGroups: ["gateway.k8s.aws"]
    resources: ["loadbalancerconfigurations"]
    verbs: ["get", "list"]
  - apiGroups: ["postgresql.cnpg.io"]
    resources: ["clusters"]
    verbs: ["get", "list"]
  - apiGroups: ["kafka.strimzi.io"]
    resources: ["kafkas"]
    verbs: ["get", "list"]
  - apiGroups: ["rabbitmq.com"]
    resources: ["rabbitmqclusters"]
    verbs: ["get", "list"]
  - apiGroups: ["gateway.envoyproxy.io"]
    resources: ["envoyproxies", "clienttrafficpolicies"]
    verbs: ["get", "list"]
  # the service account issuer keys
  - nonResourceURLs: ["/openid/v1/jwks"]
    verbs: ["get"]
```

ConfigMaps are listed only by name, `cilium-config`, `kubeadm-config`, `kubelet-config` and
`kube-root-ca.crt` in `kube-system`, and by the labels `istio.io/rev` and
`k0s.k0sproject.io/worker-profile`. Of those only `cilium-config`, Istio's mesh configuration, and
kubeadm's, the cluster CA's and k0s's worker profile ConfigMaps in `kube-system` are kept. Pods that a controller owns are dropped while listing, their owner is checked instead. The
mirror Pods of static Pods, such as `kube-apiserver`, name their Node as controller and are kept.
Services are kept only when they have an AWS TLS listener, and CustomResourceDefinitions only when
they convert with a webhook. The service account issuer keys are read from `/openid/v1/jwks`;
when the API server does not serve it, it is skipped like a kind the cluster does not have.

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

- Hybrid key exchange settings are checked only where a resource rules it out: for the meshes on
  the [service mesh](/guides/service-mesh) page, Kubernetes components, AWS load balancers,
  CloudNativePG, Strimzi, RabbitMQ, Envoy Gateway and Traefik. Other ingress controllers are not
  checked, and no resource shows the TLS library a server is built with. Use
  [`openssl s_client`](/guides/hybrid-key-exchange) to test what an endpoint serves.
- Control plane settings are seen only where the cluster shows them: kubeadm's and k0s's
  ConfigMaps, and the `kube-apiserver` Pod of kubeadm, RKE2 and Talos. K3s and k0s run the API
  server as a process, and managed clusters show nothing of it. An `EncryptionConfiguration` is
  read only from a file given with `-f`. See [settings per distribution](/guides/distributions).
- Image signing keys are checked when the policy holds the key or certificate itself. Keys
  referenced through a KMS, a Secret or keyless signing are not.
- Istio's workload key settings are read from the mesh configuration only. A pod's
  `proxy.istio.io/config` annotation or a `ProxyConfig` can override them.
- Linkerd's certificates are not checked, because Linkerd requires ECDSA P-256.
- The Secret namespace for Istio `credentialName` is not stated by the resource, see the
  [controller matrix](/guides/controller-matrix#resolving-references-and-where-it-cannot).
- Only the leaf certificate, the first in `tls.crt`, is checked.
