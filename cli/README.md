# pqc-check

A standalone Go tool that finds weak TLS certificate and cluster keys in Kubernetes, and mesh,
load balancer, database and gateway settings that leave traffic without post-quantum protection,
for clusters where Kyverno is not installed. It applies the same rules as the policies in `../policy`.

Full documentation: <https://www.pqc-on-k8s.dev/guides/cli>

## Install

```sh
go install pqc-on-k8s.dev/cli/pqc-check@latest
```

From a checkout of this repository: `go build -o ../bin/pqc-check ./pqc-check`, or `make build-cli`
from the repository root. Release tags of this module start with `cli/`, such as `cli/v0.1.0`.

Needs Go 1.27 or newer. The only dependencies are `client-go`, `apimachinery` and `sigs.k8s.io/yaml`.

## Use

```sh
pqc-check                                  # the cluster in your current kubeconfig context, read-only
pqc-check --namespace prod --profile strict
pqc-check --inspect-secrets                # also read the certificates of referenced Secrets
pqc-check -f manifests/                    # offline, no cluster
helm template ./chart | pqc-check -f -
pqc-check -o json
```

Exit code `0` means nothing at or above `--fail-on` (default `error`), `1` means findings, `2`
means a usage or runtime error. Run `pqc-check -h` for all flags.

## What it checks

`Certificate`, `Ingress`, Gateway API `Gateway`, `ListenerSet`, `HTTPRoute`, `GRPCRoute`, and the
resources of Traefik, Contour, Kong (`TCPIngress`), Cilium (network policies), Pomerium, Citrix, F5 BIG-IP CIS, Avi AKO, Skipper, Istio, Apache APISIX, NGINX Ingress Controller (F5) and
Emissary-ingress (`Host`, `TLSContext`). It also checks the service mesh settings of Istio,
Linkerd, Consul and Kuma, encryption between nodes and clusters in Cilium, Calico, Submariner and
Skupper, and `podCertificate` volumes in pods and workloads (`internal/check/mesh.go`).

`internal/check/platform.go` checks the cluster itself: kubeadm's key algorithm, the service
account issuer keys from `/openid/v1/jwks`, the CAs of webhooks, aggregated APIs and conversion
webhooks, `--tls-curve-preferences` and `tlsCurvePreferences`, encryption at rest, and the keys
that Kyverno and Sigstore policy-controller verify image signatures with.
`internal/check/services.go` checks the TLS settings of AWS load balancers, CloudNativePG,
Strimzi, RabbitMQ, Envoy Gateway and Traefik.

The list is the registry in `internal/check/registry.go`. Kinds the cluster does not serve are
skipped. ConfigMaps are listed only by the names `cilium-config`, `kubeadm-config`,
`kubelet-config` and `kube-root-ca.crt` and the labels `istio.io/rev` and
`k0s.k0sproject.io/worker-profile`, and pods that a controller owns are dropped while listing,
except the mirror Pods of static Pods. With `-f`, kubeadm's `ClusterConfiguration`, a
`KubeletConfiguration`, an `EncryptionConfiguration`, k0s's `ClusterConfig`, a Talos machine
configuration and a saved JSON Web Key Set are read too. `internal/check/distributions.go` holds
the checks for k0s, Talos and the cluster CA.

Besides single resources it follows TLS Secret references to the Certificate that fills them, and
with `--inspect-secrets` to the certificate in the Secret, including the fixed-name CA Secrets of
Istio and the Hubble and Cluster Mesh Secrets of Cilium. It never lists Secrets, reads only the
certificate (`tls.crt`, or `ca-cert.pem` for Istio's CA) and never a private key. References it cannot resolve are reported as `PQC006` at info level,
not guessed.

## Test

```sh
go vet ./... && go test -count=1 ./...
```

The tests include the fixtures shared with the policy tests in `../policy/tests`, and real
certificates generated on the fly for the Secret inspection.

## Not verified

The tool has been run against manifest files and against live kubeadm, K3s, RKE2 and k0s clusters.
Its findings matched the tables in the [distribution guide](../website/src/content/guides/distributions.md).
Its unit tests use fake
clients for the cluster code. The mesh, cloud load balancer, database and broker checks were not run
against those products, only their CRDs were used as stand-ins in the Kyverno tests, so they remain
unverified against a live installation. Talos Linux was not tested.
