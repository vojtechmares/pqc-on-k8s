---
title: Traefik
topic: Ingress controller and Gateway API
covers: Traefik Proxy v3 with Ingress, Gateway API, IngressRoute, TLSOption, TLSStore and ServersTransport
lead: >-
  Traefik already negotiates a hybrid post-quantum key exchange with clients that offer one. Keep
  it that way, decide whether to require it, and fix the certificate keys behind your routes.
rules: [PQC001, PQC002, PQC003, PQC004, PQC009]
guides: [hybrid-key-exchange, tls-settings, backend-tls, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, tls-settings, backend-tls, controller-matrix]
---

# Introduction

## The issue

Traefik terminates TLS with the Go standard library and keeps Go's defaults for every TLS option
you do not set. Go offers `X25519MLKEM768` by default since Go 1.24, and Go 1.26 added
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. Per
[Traefik's documentation](https://doc.traefik.io/traefik/security/tls-algorithms/), a Traefik
without TLS options already negotiates a hybrid key exchange with every TLS 1.3 client that offers
one, and other clients connect with a classical one.

What can still go wrong is what you set yourself:

- A `TLSOption` with a `curvePreferences` list replaces Go's default list, and a `maxVersion` below
  TLS 1.3 rules the hybrid groups out.
- The connection from Traefik to a backend is a second TLS connection, set by a `ServersTransport`.
- cert-manager does not read annotations on an `IngressRoute`, so a key size set there does
  nothing, and a Certificate without a `privateKey` gets RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Keep the defaults

For most clusters the right change is none. Do not set `curvePreferences` unless you need to, as
each option you set replaces Go's default for that option. Look for `TLSOption` resources whose
`curvePreferences` hold no hybrid group or whose `maxVersion` is below `VersionTLS13`: `pqc-check`
reports them as `PQC009`. Tested with Traefik 3.7.19: `X25519MLKEM768` by default, removed by
`curvePreferences: [CurveP256, X25519]`, kept by `[X25519MLKEM768, X25519]`. From v3.7.21 and v3.8.1
Traefik warns about a list without a post-quantum group, at WARN level: set `log.level` to WARN.

## Require it, if your clients can

To refuse every client that cannot offer a post-quantum key exchange, including every TLS 1.2
client, use the example from Traefik's documentation. A `TLSOption` named `default` applies to the
routers that have no option of their own:

```yaml
apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: default
  namespace: default
spec:
  minVersion: VersionTLS13
  curvePreferences:
    - X25519MLKEM768
    - SecP256r1MLKEM768
    - SecP384r1MLKEM1024
```

In the website's test with Traefik 3.7.19, this example refused X25519-only and TLS 1.2 clients,
and accepted `X25519MLKEM768` and `SecP384r1MLKEM1024`.

Check your client mix first. Older operating systems, older Java runtimes and tools built on older
TLS libraries offer only classical curves and are refused. The hybrid groups add about 1.2 KB to
the first handshake message, which can upset network equipment that inspects TLS, so roll out on a
staging path and watch handshake errors.

## Tighten the TLS versions

To require TLS 1.3 without fixing the curves, set only `minVersion: VersionTLS13` in the `default`
`TLSOption`. Never set it below `VersionTLS12`. TLS 1.3 cipher suites are not configurable. For
TLS 1.2, `cipherSuites` takes the Go names, and Traefik warns that it also accepts insecure suites
for legacy clients, so list only ECDHE suites with AES-GCM or ChaCha20-Poly1305.

## Mind the backend connection

A `ServersTransport` sets the TLS from Traefik to your backends: `minVersion`, `maxVersion` and
`cipherSuites`. It has no curve setting, so Go's defaults apply, `X25519MLKEM768` included, as long
as the backend offers it too. Do not cap `maxVersion` at `VersionTLS12`.

## Fix the certificate keys

cert-manager reads its annotations on `Ingress`, Gateway API `Gateway` and `ListenerSet`. For an
`IngressRoute`, `IngressRouteTCP` or `TLSStore`, create a `Certificate` and name its Secret in
`spec.tls.secretName` or `spec.defaultCertificate.secretName`.

::: {.include src="shared/certificate-keys.md"}
:::

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

## Keep it checked

`pqc-check` follows the Secrets of `IngressRoute`, `IngressRouteTCP` and `TLSStore`, in both the
`traefik.io` and the legacy `traefik.containo.us` groups, back to their Certificates, and checks
`TLSOption` and `ServersTransport`. The Kyverno policies report weak keys and annotations that do
nothing, in Audit mode, once a directory's `kyverno-rbac.yaml` lets Kyverno read the resources.
Existing resources get a report reliably only after a change. `policy/kyverno/profiles/baseline-enforce`
blocks weak keys at admission.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/traefik-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
kubectl apply -f policy/kyverno/gateways/traefik-tls-hybrid-key-exchange.yaml
kubectl apply -f policy/kyverno/gateways/kyverno-rbac.yaml
```
