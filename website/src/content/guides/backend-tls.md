---
title: Backend TLS and TLS origination
description: The TLS connection from a gateway or proxy to the backend, and where Gateway API, Envoy Gateway, Istio, Traefik, NGINX and Contour set its versions and curves.
section: Hardening
order: 13
---

## The second connection

A gateway that terminates TLS opens a new connection to the backend. When that connection is TLS
too, re-encryption or TLS origination, it has its own key exchange, chosen by the gateway as a
client and by the backend as a server. A hybrid key exchange on the front connection says nothing
about this one. If the path between gateway and backend leaves your cluster or crosses a network
you do not trust, it needs the same care as the front.

The backend side is covered in [databases and message brokers](/guides/databases-and-brokers)
and [hybrid key exchange](/guides/hybrid-key-exchange). This page is about the gateway as a
client.

## Gateway API

[`BackendTLSPolicy`](https://gateway-api.sigs.k8s.io/guides/tls/) turns on TLS to a backend. Its
fields are `targetRefs`, `validation`, with the CA, hostname and subject alternative names, and
free-form `options`. It has no field for TLS versions or curves, so those come from the
implementation's defaults or its own resources.

## Envoy Gateway

Envoy Gateway sets the TLS to backends in the `EnvoyProxy` resource, `spec.backendTLS`, and the
TLS from clients in `ClientTrafficPolicy`, `spec.tls`. Both take `minVersion`, `maxVersion`,
`ciphers`, `ecdhCurves` and `signatureAlgorithms`.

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

[Envoy 1.40](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0) "Added
X25519MLKEM768 (hybrid post-quantum key exchange) to the default ECDH curves for both upstream and
downstream TLS connections (including FIPS builds)". Earlier Envoy versions default to classical
curves. Envoy Gateway 1.10.0 deploys Envoy 1.40.2. The CRD accepts `X25519MLKEM768` in
`ecdhCurves` of `EnvoyProxy`, but I did not test the handshake to a backend, so I cannot say which
group a backend gets. Set `ecdhCurves` explicitly and test the backend connection.

## Istio

A `DestinationRule` with TLS mode `SIMPLE` or `MUTUAL` originates TLS to a backend.
`ClientTLSSettings` has no field for versions or curves. The mesh wide
`meshConfig.tlsDefaults.ecdhCurves` applies to TLS that is not mesh mTLS, see
[service mesh mTLS](/guides/service-mesh).

## Traefik

A `ServersTransport` sets the TLS to backends, with `minVersion`, `maxVersion` and
`cipherSuites`. It has no curve setting, so Traefik's Go defaults apply, which include
`X25519MLKEM768`. Do not cap `maxVersion` at `VersionTLS12`. A `TLSOption` sets the TLS from
clients and has `curvePreferences`, which replaces Go's defaults when set, see
[hybrid key exchange](/guides/hybrid-key-exchange).

## NGINX

[`proxy_ssl_protocols`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) defaults to
`TLSv1.2 TLSv1.3`. The groups come from OpenSSL, so NGINX built with OpenSSL 3.5 or newer offers
`X25519MLKEM768` by default. `proxy_ssl_conf_command` "Sets arbitrary OpenSSL configuration
commands when establishing a connection with the proxied HTTPS server", which can set them
explicitly:

```nginx
proxy_ssl_conf_command Groups X25519MLKEM768:X25519:prime256v1;
```

Which OpenSSL your NGINX based controller image ships I did not check for each one.

## Contour and Kong

[Contour](https://projectcontour.io/resources/compatibility-matrix/) 1.33.8 is tested with Envoy
1.38.9, whose default curves have no hybrid group. Kong OSS 3.9.5 pins
[OpenSSL 3.2.3](https://github.com/Kong/kong/blob/3.9.5/.requirements), which has no ML-KEM.

## What the tools here check

| Rule | Checks |
| --- | --- |
| `PQC009` | Envoy Gateway `EnvoyProxy` `backendTLS` and `ClientTrafficPolicy` `tls` with `maxVersion` below 1.3, or `ecdhCurves` without a hybrid group. |
| `PQC009` | Traefik `ServersTransport` and `TLSOption` with `maxVersion` below `VersionTLS13`, and a `TLSOption` `curvePreferences` list without a hybrid group. |

The checks see only what a resource sets. An Envoy Gateway without `ecdhCurves` passes, even on an
Envoy version whose defaults are classical. The Kyverno policies are opt-in, in
`policy/kyverno/gateways/`.

## Related

- [Hybrid key exchange on your ingress](/guides/hybrid-key-exchange)
- [Service mesh mTLS](/guides/service-mesh)
- [TLS versions and cipher suites](/guides/tls-settings)
