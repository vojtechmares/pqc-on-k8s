---
title: NGINX Ingress Controller
topic: Ingress controller
covers: The F5 NGINX Ingress Controller with Ingress and VirtualServer, and its TLS to backends
lead: >-
  NGINX offers hybrid post-quantum key exchange by default when it is built with OpenSSL 3.5 or
  later. Check what your image is built with, keep the curve list open, and fix the certificate
  keys behind your VirtualServers.
rules: [PQC001, PQC002, PQC003, PQC004]
guides: [hybrid-key-exchange, tls-settings, backend-tls, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [hybrid-key-exchange, backend-tls, controller-matrix]
---

# Introduction

## The issue

The F5 NGINX Ingress Controller is not the retired ingress-nginx project: it is F5's controller,
with its own `VirtualServer` resource. "NGINX" was the most used ingress provider in the CNCF end
user survey of 2021, at 50.5%, a figure that covers both controllers and plain nginx.

Per the [NGINX post on post-quantum cryptography](https://blog.nginx.org/blog/pqc-nginx), "NGINX
Open Source supports it by default when it uses OpenSSL 3.5 or later." So whether your ingress
negotiates `X25519MLKEM768` depends on the OpenSSL in the image, which depends on the image variant
and version. Two settings can still take it away: a curve list of your own, and a TLS version cap
below 1.3. The connection from NGINX to a backend is a second TLS connection with its own groups.

On the certificate side, cert-manager reads its annotations on `Ingress` resources, not on a
`VirtualServer`. An annotation there does nothing, and a Certificate without a `privateKey` gets
RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Check the image's OpenSSL

There is no setting to flip when the image is built with OpenSSL 3.5 or later: the group is on by
default. Check the image variant and version you run against the NGINX post, and upgrade to one
that ships OpenSSL 3.5 if it does not. Then verify, below.

## Keep the curves open

If you set `ssl_ecdh_curve` yourself, make sure `X25519MLKEM768` is in it, with a classical group such as `X25519` after it for clients without
post-quantum support. Keep TLS 1.3 allowed: the hybrid groups are not defined for TLS 1.2. For
TLS 1.2, allow only ECDHE with an AEAD cipher.

## Mind the backend connection

NGINX takes the groups of its connections to backends from OpenSSL too, so with OpenSSL 3.5 or
later it offers `X25519MLKEM768` there by default. `proxy_ssl_protocols` defaults to
`TLSv1.2 TLSv1.3`, and
[`proxy_ssl_conf_command`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) can set the
groups explicitly:

```nginx
proxy_ssl_conf_command Groups X25519MLKEM768:X25519:prime256v1;
```

## Fix the certificate keys

For a `VirtualServer`, create a `Certificate` and name its Secret in `spec.tls.secret`. For an
`Ingress`, set the key in the Certificate or in the cert-manager annotations on it.

::: {.include src="shared/certificate-keys.md"}
:::

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

That test shows what one client gets. To see what your clients negotiate, add
[`$ssl_curve`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_curve) to the
access log. The ConfigMap's
[`log-format`](https://docs.nginx.com/nginx-ingress-controller/configuration/global-configuration/configmap-resource/)
key replaces the whole format, so append it to the default:

```yaml
log-format: >-
  $remote_addr - $remote_user [$time_local] "$request" $status
  $body_bytes_sent "$http_referer" "$http_user_agent"
  "$http_x_forwarded_for" curve=$ssl_curve
```

Count the groups in the controller's output over a week, from your log collection, as
`kubectl logs` returns only what the node still keeps:

```sh
kubectl logs -n <namespace> <controller-pod> \
  | grep -o 'curve=[^ ]*' | sort | uniq -c
```

The website tested the nginx of the 5.8.1 images, which logs the hybrid group as
`X25519MLKEM768`. Values such as `X25519` or `prime256v1` are clients without it, which a curve
list of only post-quantum groups would refuse. A line is a request, not a client, so check the
user agents behind them.

## Keep it checked

`pqc-check` follows `Ingress` and `VirtualServer` Secrets back to their Certificates. It does not
see the TLS library in the image, so the OpenSSL test above stays your check for the key exchange.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/nginx-inc-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
