---
title: ingress-nginx
topic: Ingress controller, retired
covers: The retired Kubernetes ingress-nginx controller, its ConfigMap and the Ingress resources it serves
lead: >-
  ingress-nginx is retired and gets no more security fixes. Harden what you run while you plan the
  move, and carry the certificate keys over to whatever replaces it.
rules: [PQC001, PQC002, PQC004, PQC005]
guides: [hybrid-key-exchange, tls-settings, certificate-keys, controller-matrix, migration-overview, cli]
listed-on: [hybrid-key-exchange, tls-settings, controller-matrix]
---

# Introduction

## The issue

The Kubernetes project
[announced the retirement](https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/) of
ingress-nginx on 11 November 2025, and its
[repository](https://github.com/kubernetes/ingress-nginx) has been archived and read-only since
24 March 2026. The project says there will be no further releases or security fixes. In
[their statement](https://kubernetes.io/blog/2026/01/29/ingress-nginx-statement/) of 29 January
2026, the Kubernetes Steering and Security Response Committees called it critical infrastructure
"for about half of cloud native environments", a figure from internal Datadog research.

That puts two problems on the same desk. A post-quantum migration means changing TLS settings
and keys at the ingress, and the ingress in question will not change any more. And whatever
replaces it has to serve the same hosts with certificates whose keys you choose, not cert-manager's
silent default of RSA 2048.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Plan the migration

Migrate rather than configure. The website's guides cover the replacements: the conformant
Gateway API implementations and the ingress controllers that are still maintained, with what each
documents about hybrid key exchange. Prefer one whose vendor documents `X25519MLKEM768`, such as
Traefik, NGINX built with OpenSSL 3.5 or later, GKE Gateway, or the Istio ingress gateway, which
documents it as opt-in. Each has
its own handbook in this series.

## Harden what runs today

Until the move, the controller's
[ConfigMap](https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/)
holds the TLS settings: `ssl-protocols` (default `TLSv1.2 TLSv1.3`), `ssl-ciphers` and
`ssl-ecdh-curve` (default `auto`). Keep TLS 1.3 in `ssl-protocols`, as the hybrid groups need it.
If you set `ssl-ecdh-curve` yourself, make sure `X25519MLKEM768` is in it. NGINX offers the group
by default when it is built with OpenSSL 3.5 or later. The website checked the v1.15.1 image: it is
built with OpenSSL 3.5.5, and its nginx negotiated `X25519MLKEM768` by default. Test the image you
run, see below.

Never add TLS 1.0 or 1.1 to `ssl-protocols`. For TLS 1.2, `ssl-ciphers` should allow only ECDHE
with an AEAD cipher, such as `ECDHE-ECDSA-AES256-GCM-SHA384` and
`ECDHE-RSA-CHACHA20-POLY1305`. Avoid static RSA key exchange, CBC modes, 3DES, RC4 and SHA-1.

## Fix the certificate keys

ingress-nginx serves the Secrets named in `Ingress` `spec.tls[].secretName`. When cert-manager
fills them from annotations on the Ingress, the key is set there. The same Certificates and
annotations move with you to the next controller.

::: {.include src="shared/certificate-keys.md"}
:::

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

That test shows what one client gets. To see what your clients negotiate, add
[`$ssl_curve`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_curve) to the
access log. The ConfigMap's
[`log-format-upstream`](https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/#log-format-upstream)
replaces the whole format, so append it to the default:

```yaml
log-format-upstream: >-
  $remote_addr - $remote_user [$time_local] "$request" $status
  $body_bytes_sent "$http_referer" "$http_user_agent" $request_length
  $request_time [$proxy_upstream_name] [$proxy_alternative_upstream_name]
  $upstream_addr $upstream_response_length $upstream_response_time
  $upstream_status $req_id curve=$ssl_curve
```

Count the groups in the controller's output over a week, from your log collection, as
`kubectl logs` returns only what the node still keeps:

```sh
kubectl logs -n ingress-nginx -l app.kubernetes.io/component=controller \
  --tail=-1 | grep -o 'curve=[^ ]*' | sort | uniq -c
```

The v1.15.1 image runs nginx 1.27.1, which logs the hybrid group by its number, `0x11ec`. Values
such as `X25519` or `prime256v1` are clients without it. A line is a request, not a client, so
check the user agents behind them.

## Keep it checked

`pqc-check` follows each Ingress to the Certificate behind its Secret, and with
`--inspect-secrets` reads the certificate itself, also where cert-manager is not the issuer. The
Kyverno policies report weak keys in Audit mode, and `policy/kyverno/profiles/baseline-enforce`
blocks new ones while you migrate:

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
```
