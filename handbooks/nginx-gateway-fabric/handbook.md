---
title: NGINX Gateway Fabric
topic: Gateway API implementation
covers: NGINX Gateway Fabric with Gateway, HTTPRoute and BackendTLSPolicy
lead: >-
  NGINX offers hybrid post-quantum key exchange by default when it is built with OpenSSL 3.5 or
  later. Check what your NGINX Gateway Fabric image is built with, and fix the keys behind your
  Gateway listeners.
rules: [PQC001, PQC002, PQC003, PQC004]
guides: [hybrid-key-exchange, backend-tls, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, backend-tls, controller-matrix]
---

# Introduction

## The issue

NGINX Gateway Fabric is a conformant Gateway API implementation built on NGINX, and one of
eight in the same band of public manifest counts. Per the
[NGINX post on post-quantum cryptography](https://blog.nginx.org/blog/pqc-nginx), "NGINX Open
Source supports it by default when it uses OpenSSL 3.5 or later." Which OpenSSL your image uses
depends on the image variant and version, so the key exchange your clients get depends on the image
you run.

The Gateway API has no portable setting for TLS versions or curves, neither in a listener's
`tls.options` nor in `BackendTLSPolicy`. Listener certificates come from Gateway `certificateRefs`, usually filled by cert-manager from
annotations on the Gateway. Without a key setting cert-manager generates RSA 2048, and an
annotation on an `HTTPRoute` does nothing. The website tested this with cert-manager 1.21.3.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Check the image's OpenSSL

There is no setting to flip when the image is built with OpenSSL 3.5 or later: the group is on by
default, also on connections to backends, which must offer it too. Check the image variant and
version you run against the NGINX post, and upgrade to one that ships OpenSSL 3.5 if it does not.

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

That test shows what one client gets. To see what your clients negotiate, add
[`$ssl_curve`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_curve) to the
access log format in the
[`NginxProxy`](https://docs.nginx.com/nginx-gateway-fabric/how-to/data-plane-configuration/)
resource, from NGINX Gateway Fabric 2.3.0. The format replaces the default one:

```yaml
spec:
  logging:
    accessLog:
      format: >-
        $remote_addr - $remote_user [$time_local] "$request" $status
        $body_bytes_sent "$http_referer" "$http_user_agent"
        curve=$ssl_curve
```

NGINX runs in a pod of its own for each Gateway. Count the groups in its output over a week, from
your log collection, as `kubectl logs` returns only what the node still keeps:

```sh
kubectl logs -n <gateway-namespace> <gateway-pod> -c nginx \
  | grep -o 'curve=[^ ]*' | sort | uniq -c
```

The website tested the nginx of the 2.9.2 image, which logs the hybrid group as
`X25519MLKEM768`. Values such as `X25519` or `prime256v1` are clients without it. A line is a
request, not a client, so check the user agents behind them.

## Fix the certificate keys

Set the key in the cert-manager annotations on the `Gateway`, or in the Certificate whose Secret a
listener references. A listener's `certificateRefs` may name a Secret in another namespace.

::: {.include src="shared/certificate-keys.md"}
:::

## Keep it checked

`pqc-check` follows Gateway listener Secrets back to their Certificates, also across namespaces,
and warns about cert-manager annotations on an `HTTPRoute` or `GRPCRoute`. It does not see the
TLS library in the image, so the OpenSSL test stays your check for the key exchange.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies and the HTTPRoute warning, Audit mode
```
