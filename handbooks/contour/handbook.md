---
title: Contour
topic: Ingress controller
covers: Contour with HTTPProxy and Ingress, its configuration file and the Envoy it runs
lead: >-
  Contour's key exchange is Envoy's, and the Envoy it is tested with offers no hybrid group by
  default. Track the Envoy version, require TLS 1.3 where you can, and fix the keys behind your
  HTTPProxies.
rules: [PQC001, PQC002, PQC003, PQC004]
guides: [hybrid-key-exchange, tls-settings, backend-tls, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, tls-settings, backend-tls, controller-matrix]
---

# Introduction

## The issue

Contour configures Envoy, so the key exchange your clients get is Envoy's. Per Contour's
[compatibility matrix](https://projectcontour.io/resources/compatibility-matrix/), Contour 1.33.8
is tested with Envoy 1.38.9, whose default curves have no hybrid group.
[Envoy 1.40.0](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0) added
`X25519MLKEM768` to the default curves for both client and server connections. No Contour
documentation on post-quantum key exchange was found.

Contour's own settings decide the rest. `HTTPProxy` sets the minimum TLS version per virtual host,
`1.2` by default, and the cipher suites are in Contour's configuration file, for TLS 1.2 only. On
the certificate side, cert-manager does not read annotations on an `HTTPProxy`, so a key size set
there does nothing, and a Certificate without a `privateKey` gets RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Track the Envoy version

Check which Envoy your Contour release is tested with in the compatibility matrix. A hybrid key
exchange by default needs Envoy 1.40.0 or later. Until your release ships one, verify what you
serve, below, rather than assume.

## Require TLS 1.3 where you can

The hybrid groups need TLS 1.3. Set it per virtual host in the
[`HTTPProxy`](https://projectcontour.io/docs/main/config/tls-termination/) when your clients allow:

```yaml
spec:
  virtualhost:
    fqdn: app.example.com
    tls:
      secretName: app-example-com-tls
      minimumProtocolVersion: "1.3"
```

For TLS 1.2 clients, set `cipher-suites` under `tls` in Contour's
[configuration file](https://projectcontour.io/docs/main/configuration/) to ECDHE suites with an
AEAD cipher only. Avoid static RSA key exchange, CBC modes, 3DES, RC4 and SHA-1.

## Fix the certificate keys

Create a `Certificate` and name its Secret in `spec.virtualhost.tls.secretName`, which may also
take the form `namespace/name`. For an `Ingress`, set the key in the cert-manager annotations.

::: {.include src="shared/certificate-keys.md"}
:::

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

## Keep it checked

`pqc-check` follows `HTTPProxy` and `Ingress` Secrets back to their Certificates, and warns about
cert-manager annotations on an `HTTPProxy`. It does not see Envoy's version, so the OpenSSL test
stays your check for the key exchange.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/contour-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
