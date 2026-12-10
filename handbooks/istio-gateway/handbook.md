---
title: the Istio ingress gateway
topic: Gateway API implementation and ingress gateway
covers: Istio Gateway resources and Gateway API on Istio, ecdhCurves, COMPLIANCE_POLICY and DestinationRule TLS
lead: >-
  From Istio 1.32 the ingress gateway offers hybrid post-quantum key exchange by default, per the
  source code. Keep your
  curve lists from taking it away, require it where you can, and fix the keys behind your gateways.
rules: [PQC001, PQC002, PQC003, PQC004, PQC009]
guides: [hybrid-key-exchange, service-mesh, tls-settings, backend-tls, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, tls-settings, backend-tls, controller-matrix]
---

# Introduction

## The issue

Istio's gateways are Envoy proxies. Istio 1.32 builds them on Envoy 1.40.3, and
[Envoy 1.40.0](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0)
added `X25519MLKEM768` to its default curves. Istio 1.31 is built on Envoy 1.39, whose defaults are
classical. Istio 1.32 also added an
[`ecdhCurves` field](https://istio.io/latest/docs/reference/config/networking/gateway/) to each
`Gateway` server, and Istio 1.27 added
[`COMPLIANCE_POLICY=pqc`](https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/),
which requires the hybrid group and TLS 1.3.

A curve list replaces Envoy's default, so a list without the hybrid group turns it off, and so
does a `maxProtocolVersion` below TLS 1.3. Certificates come from `credentialName` on an Istio
`Gateway`, or from `certificateRefs` on a Gateway API `Gateway`. cert-manager does not read
annotations on an Istio `Gateway`, and a Certificate without a `privateKey` gets RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Run Istio 1.32 or later

On 1.32 the gateway offers `X25519MLKEM768` without any setting, per Istio's code and its Envoy
version rather than Istio's documentation, so test it. The per-server `ecdhCurves` field also
needs 1.32. On 1.27 to 1.31 the documented way is `COMPLIANCE_POLICY=pqc`, below, which refuses
clients without the group.

## Keep the curve lists open

Set `ecdhCurves` only when you want a fixed list, and keep a classical group in it. The same goes
for `meshConfig.tlsDefaults.ecdhCurves`, the default for TLS that is not mesh mTLS.

```yaml
apiVersion: networking.istio.io/v1
kind: Gateway
metadata:
  name: web
  namespace: istio-system
spec:
  selector:
    istio: ingressgateway
  servers:
    - port: { number: 443, name: https, protocol: HTTPS }
      hosts: ["app.example.com"]
      tls:
        mode: SIMPLE
        credentialName: app-example-com-tls
        minProtocolVersion: TLSV1_3
        ecdhCurves: [X25519MLKEM768, X25519]
```

`minProtocolVersion` defaults to `TLSV1_2`. For TLS 1.2 clients, list only ECDHE suites with an
AEAD cipher in `cipherSuites`, and never cap `maxProtocolVersion` below `TLSV1_3`.

## Require it, if every client can

`COMPLIANCE_POLICY=pqc` on istiod enforces TLS 1.3 and `X25519MLKEM768` for gateways, mesh mTLS
and istiod's xDS server, with no fallback. Its help text says "This policy is experimental."

```sh
helm upgrade istiod istio/istiod -n istio-system --reuse-values \
  --set env.COMPLIANCE_POLICY=pqc
```

## Mind the backend connection

A `DestinationRule` with TLS mode `SIMPLE` or `MUTUAL` originates TLS to a backend. Its settings
have no field for versions or curves, so `meshConfig.tlsDefaults` applies.

## Fix the certificate keys

Create a `Certificate` and name its Secret in `credentialName`, in the namespace of the gateway
workload. On a Gateway API `Gateway`, the cert-manager annotations work.

::: {.include src="shared/certificate-keys.md"}
:::

## Verify and keep it checked

::: {.include src="shared/verify-tls.md"}
:::

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/istio-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
kubectl apply -f policy/kyverno/meshes/istio-gateway-hybrid-key-exchange.yaml
kubectl apply -f policy/kyverno/meshes/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
