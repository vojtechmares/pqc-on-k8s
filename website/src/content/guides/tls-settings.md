---
title: TLS versions and cipher suites per controller
description: Recommended TLS versions, cipher suites and curves, with the settings for Traefik, Istio, Contour, Kong, Envoy Gateway and ingress-nginx.
section: Hardening
order: 4
---

## What to aim for

| Setting | Recommendation |
| --- | --- |
| Minimum TLS version | **TLS 1.3** if your clients allow it, otherwise TLS 1.2. Never TLS 1.0 or 1.1. |
| Key exchange | Hybrid `X25519MLKEM768` first, then `X25519` and the NIST curves as fallback. See [hybrid key exchange](/guides/hybrid-key-exchange). |
| TLS 1.3 cipher suites | `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`. They are not configurable in most servers and all of them are acceptable. |
| TLS 1.2 cipher suites | Only ECDHE with an AEAD cipher, see the list below. |
| Certificate key | ECDSA P-384, or at least RSA 4096. See [certificate key choices](/guides/certificate-keys). |

TLS 1.2 cipher suites worth allowing, in the OpenSSL and Go spelling:

| OpenSSL name | Go name |
| --- | --- |
| `ECDHE-ECDSA-AES256-GCM-SHA384` | `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` |
| `ECDHE-RSA-AES256-GCM-SHA384` | `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` |
| `ECDHE-ECDSA-CHACHA20-POLY1305` | `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` |
| `ECDHE-RSA-CHACHA20-POLY1305` | `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` |
| `ECDHE-ECDSA-AES128-GCM-SHA256` | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` |
| `ECDHE-RSA-AES128-GCM-SHA256` | `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` |

Avoid static RSA key exchange (`TLS_RSA_WITH_*`), CBC modes, 3DES, RC4 and SHA-1 signatures.

AES-256 gives a larger safety margin than AES-128 and is what NSA's CNSA 2.0 suite names, but
AES-128 in GCM mode remains in widespread use. Choose based on your compliance needs.

## Where to set it

Settings differ per controller. Every field below comes from the linked vendor documentation.
Test any change on a non-production path first.

Gateway API implementations appear here only if the [Gateway API implementations page](https://gateway-api.sigs.k8s.io/docs/implementations/list/#conformant)
lists them as Conformant. Ingress controllers are covered whatever their Gateway API status.

### Traefik

[Traefik's defaults](https://doc.traefik.io/traefik/security/tls-algorithms/) are the Go defaults:
minimum TLS 1.2, the cipher suites Go considers secure, and hybrid key exchange for clients that
offer it. To require TLS 1.3 everywhere:

```yaml
apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: default
  namespace: default
spec:
  minVersion: VersionTLS13
```

Do not set `minVersion` below `VersionTLS12`. In TLS 1.3 the cipher suites are not configurable.
For TLS 1.2 the `cipherSuites` list accepts the Go names above, and Traefik's page warns that it
also accepts insecure ones for legacy clients, so list only what you need.

### Istio gateway

The [`Gateway` server TLS settings](https://istio.io/latest/docs/reference/config/networking/gateway/)
have `minProtocolVersion` (default `TLSV1_2`), `maxProtocolVersion`, `cipherSuites` and `ecdhCurves`:

```yaml
tls:
  mode: SIMPLE
  credentialName: app-example-com-tls
  minProtocolVersion: TLSV1_2
  cipherSuites:
    - ECDHE-ECDSA-AES256-GCM-SHA384
    - ECDHE-RSA-AES256-GCM-SHA384
    - ECDHE-ECDSA-CHACHA20-POLY1305
    - ECDHE-RSA-CHACHA20-POLY1305
```

`ecdhCurves` on a `Gateway` server is new in Istio 1.32. For mesh wide defaults, see
`meshConfig.tlsDefaults`, which also has `ecdhCurves`, in the
[mesh config reference](https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/). It
does not apply to `ISTIO_MUTUAL` traffic. Either curve list replaces Envoy's default, so keep
`X25519MLKEM768` in it, see [service mesh mTLS](/guides/service-mesh).

### Contour

[`HTTPProxy`](https://projectcontour.io/docs/main/config/tls-termination/) sets the minimum
protocol version per virtual host, with `1.2` as the default:

```yaml
spec:
  virtualhost:
    fqdn: app.example.com
    tls:
      secretName: app-example-com-tls
      minimumProtocolVersion: "1.3"
```

Cipher suites are set in Contour's own [configuration file](https://projectcontour.io/docs/main/configuration/),
under `tls` as `cipher-suites`, and apply to TLS 1.2 only.

### Kong

Kong's [configuration reference](https://developer.konghq.com/gateway/configuration/) has
`ssl_protocols` (default `TLSv1.2 TLSv1.3`) and `ssl_cipher_suite` (`modern`, `intermediate`, `old`,
`fips` or `custom`, default `intermediate`). Kong
[reads each setting from an environment variable](https://developer.konghq.com/gateway/manage-kong-conf/)
named after it with a `KONG_` prefix, so `ssl_cipher_suite` becomes `KONG_SSL_CIPHER_SUITE=modern`. I did not find
documentation for post-quantum key exchange in Kong.

### Envoy Gateway

[`ClientTrafficPolicy`](https://gateway.envoyproxy.io/docs/api/extension_types/) has client TLS
settings under `spec.tls`: `minVersion` (default TLS 1.2), `maxVersion`, `ciphers`, `ecdhCurves`,
`signatureAlgorithms` and `alpnProtocols`. I tested with Envoy Gateway 1.10.0. `ecdhCurves: [X25519]`
removes the hybrid group, `ecdhCurves: [X25519MLKEM768, X25519]` keeps it, and `maxVersion: "1.2"`
gives TLS 1.2.

### ingress-nginx (retired)

The [ConfigMap](https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/)
keys are `ssl-protocols` (default `TLSv1.2 TLSv1.3`), `ssl-ciphers` and `ssl-ecdh-curve`
(default `auto`). The project is retired and archived, so use this only to harden an existing
install while you migrate, for example to Gateway API.

### Gateway API itself

The Gateway API [`tls.options`](https://gateway-api.sigs.k8s.io/guides/tls/) field on a listener
is for "implementation-specific features", which means there is no portable setting for minimum
version or ciphers. Use your implementation's policy resource.

## Related

- [Hybrid key exchange](/guides/hybrid-key-exchange)
- [Controller matrix](/guides/controller-matrix)
