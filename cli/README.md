# pqc-check

A standalone Go tool that finds weak TLS certificate keys in Kubernetes, for clusters where Kyverno
is not installed. It applies the same rules as the policies in `../policy`.

Full documentation: <https://www.pqc-on-k8s.dev/guides/cli/>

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
pqc-check --inspect-secrets                # also read tls.crt of referenced Secrets
pqc-check -f manifests/                    # offline, no cluster
helm template ./chart | pqc-check -f -
pqc-check -o json
```

Exit code `0` means nothing at or above `--fail-on` (default `error`), `1` means findings, `2`
means a usage or runtime error. Run `pqc-check -h` for all flags.

## What it checks

`Certificate`, `Ingress`, Gateway API `Gateway`, `ListenerSet`, `HTTPRoute`, `GRPCRoute`, and the
resources of Traefik, Contour, Kong (`TCPIngress`), Cilium (network policies), Pomerium, Citrix, F5 BIG-IP CIS, Avi AKO, Skipper, Istio, Apache APISIX, NGINX Ingress Controller (F5) and
Emissary-ingress (`Host`, `TLSContext`). The list is the registry in `internal/check/registry.go`. Kinds the cluster
does not serve are skipped.

Besides single resources it follows TLS Secret references to the Certificate that fills them, and
with `--inspect-secrets` to the certificate in the Secret. It never lists Secrets, reads only
`tls.crt` and never `tls.key`. References it cannot resolve are reported as `PQC006` at info level,
not guessed.

## Test

```sh
go vet ./... && go test -count=1 ./...
```

The tests include the fixtures shared with the policy tests in `../policy/tests`, and real
certificates generated on the fly for the Secret inspection.

## Not verified

The tool has been run against manifest files, and its cluster code against fake clients, but not
against a live cluster.
