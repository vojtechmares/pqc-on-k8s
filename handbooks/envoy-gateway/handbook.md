---
title: Envoy Gateway
topic: Gateway API implementation
covers: Envoy Gateway with Gateway, ClientTrafficPolicy and EnvoyProxy, front and backend TLS
lead: >-
  Envoy Gateway 1.10.0 offers the hybrid key exchange by default, and lets you set the curves on
  both sides of the proxy. Keep the hybrid group, and fix the keys behind your Gateways.
rules: [PQC001, PQC002, PQC003, PQC004, PQC009]
guides: [hybrid-key-exchange, backend-tls, tls-settings, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, tls-settings, backend-tls, controller-matrix]
---

# Introduction

## The issue

Envoy Gateway is a conformant Gateway API implementation, and one of eight in the same band of
public manifest counts. It runs Envoy, and
[Envoy 1.40](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0) "Added
X25519MLKEM768 (hybrid post-quantum key exchange) to the default ECDH curves for both upstream and
downstream TLS connections (including FIPS builds)". Earlier Envoy versions default to classical
curves. Envoy Gateway 1.10.0 deploys Envoy 1.40.2.

Envoy Gateway has settings for both sides. `ClientTrafficPolicy` `spec.tls` sets the TLS from
clients, and the `EnvoyProxy` resource's `spec.backendTLS` the TLS to backends. Both take
`minVersion`, `maxVersion`, `ciphers`, `ecdhCurves` and `signatureAlgorithms`. A `maxVersion`
below 1.3, or a curve list without a hybrid group, rules it out.

Listener certificates come from Gateway `certificateRefs`, usually filled by cert-manager from
annotations on the Gateway. Without a key setting, cert-manager generates RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Set the client curves

With no `ClientTrafficPolicy`, Envoy Gateway 1.10.0 negotiated `X25519MLKEM768` with clients in the
website's test. To set the list yourself, put it in the `ClientTrafficPolicy` attached to your
Gateway, hybrid first and classical after it. In the same tests, `ecdhCurves: [X25519]` removed the
hybrid group, and `[X25519MLKEM768, X25519]` kept it.

```yaml
# ClientTrafficPolicy, attached to your Gateway
spec:
  tls:
    minVersion: "1.2"
    ecdhCurves:
      - X25519MLKEM768
      - X25519
      - P-256
```

Keep `maxVersion` unset or at 1.3. `minVersion` defaults to TLS 1.2. Raise it to 1.3 when your
clients allow. In the website's test, `maxVersion: "1.2"` gave TLS 1.2.

## Set the backend curves

The connection from Envoy to a backend is a second TLS connection with its own key exchange.
Gateway API's `BackendTLSPolicy` turns it on but has no field for versions or curves, so set them
in the `EnvoyProxy`:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: proxy
  namespace: envoy-gateway-system
spec:
  backendTLS:
    minVersion: "1.2"
    ecdhCurves:
      - X25519MLKEM768
      - X25519
      - P-256
```

The `EnvoyProxy` CRD accepts `X25519MLKEM768` in `ecdhCurves`. The website did not test the
handshake to a backend, so it cannot say which group a backend gets. Test the backend connection.

## Fix the certificate keys

Set the key in the cert-manager annotations on the `Gateway`, or in the Certificate whose Secret a
listener references. An annotation on an `HTTPRoute` does nothing.

::: {.include src="shared/certificate-keys.md"}
:::

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

## Keep it checked

`pqc-check` and the opt-in policies in `policy/kyverno/gateways/` report `PQC009` for a
`ClientTrafficPolicy` or `EnvoyProxy` capped below TLS 1.3, or with `ecdhCurves` and no hybrid
group. They see only what a resource sets: without `ecdhCurves` it passes, even on an Envoy whose
defaults are classical.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/gateways/envoy-gateway-client-tls.yaml
kubectl apply -f policy/kyverno/gateways/envoy-gateway-backend-tls.yaml
kubectl apply -f policy/kyverno/gateways/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these two policies.
Existing resources get a report reliably only after a change, so touch one to see its report.
