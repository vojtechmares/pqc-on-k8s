---
title: Hybrid post-quantum key exchange on your ingress
description: Enable X25519MLKEM768 on Kubernetes ingress controllers and Gateway API implementations, verify it, and see which controllers document support.
section: Hardening
order: 2
---

## What to enable

The recommended key exchange for TLS 1.3 today is the hybrid group **`X25519MLKEM768`**. It runs
classical X25519 and the post-quantum ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final))
side by side and combines the results, so the connection stays secure if either one holds.
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (August 2026) defines it, together with
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.

- It needs **TLS 1.3**. Hybrid groups are not defined for TLS 1.2.
- Clients that do not offer it simply fall back to a classical group, so enabling it is safe for
  old clients in principle. Test anyway, see the rollout notes below.
- It protects the confidentiality of the traffic. It does not change your certificates.

Keep a classical group such as `X25519` in the list as a fallback. A list that only contains
post-quantum groups will lock out clients that do not support them.

## Verify what you actually serve

Use OpenSSL 3.5 or newer, which can offer the group. This works against any TLS endpoint,
inside or outside the cluster:

```sh
openssl s_client -connect app.example.com:443 -servername app.example.com \
  -groups X25519MLKEM768 </dev/null 2>&1 \
  | grep -E "Negotiated TLS1.3 group|Peer Temp Key|alert"
```

If the server supports the group, the output reads `Negotiated TLS1.3 group: X25519MLKEM768`.
Repeat with `-groups X25519` to see what a client without post-quantum support gets: a
`Peer Temp Key: X25519` line, or a handshake failure alert if the server requires a
post-quantum group. This is the check [Traefik's documentation](https://doc.traefik.io/traefik/security/tls-algorithms/) uses.

Test through the same path your clients use. A cloud load balancer or CDN in front of the
cluster terminates TLS itself, and its settings are separate from your ingress controller.

## Support per controller

"Documented" means the vendor documentation I could read states how to enable it. "Not confirmed"
means I did not find documentation, which is not the same as not supported. Test your version.

Gateway API implementations appear in this table only if the [Gateway API implementations page](https://gateway-api.sigs.k8s.io/docs/implementations/list/#conformant)
lists them as Conformant. Ingress controllers are listed whatever their Gateway API status.

| Controller | Status | How |
| --- | --- | --- |
| [Traefik](https://doc.traefik.io/traefik/security/tls-algorithms/) | Documented, on by default | Built on Go, so it negotiates the hybrid exchange with TLS 1.3 clients that offer it. `X25519MLKEM768` is in the Go defaults since Go 1.24, and [Go 1.26](https://go.dev/doc/go1.26) added `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. Setting `curvePreferences` replaces that default list, see below. |
| [NGINX Ingress Controller and NGINX Gateway Fabric](https://blog.nginx.org/blog/pqc-nginx) | Documented | "NGINX Open Source supports it by default when it uses OpenSSL 3.5 or later." Which OpenSSL your image uses depends on the image variant and version, see the NGINX post. |
| Istio ingress gateway | Documented as opt-in, on by default from 1.32 per the source code | Istio 1.27 added [`COMPLIANCE_POLICY=pqc`](https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/), which requires `X25519MLKEM768` and TLS 1.3. Istio 1.32 added an [`ecdhCurves` field](https://istio.io/latest/docs/reference/config/networking/gateway/) per server, and its proxies are built on Envoy 1.40.3, which [offers `X25519MLKEM768` by default](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0). See [service mesh mTLS](/guides/service-mesh#istio-require-the-hybrid-key-exchange). |
| [Envoy Gateway](https://gateway.envoyproxy.io/docs/api/extension_types/) | Tested with 1.10.0 | Envoy Gateway 1.10.0 deploys Envoy 1.40.2. Without a `ClientTrafficPolicy` it negotiated `X25519MLKEM768` with clients in my test. The list is set with `spec.tls.ecdhCurves` of `ClientTrafficPolicy`, see [TLS settings](/guides/tls-settings#envoy-gateway). |
| GKE Gateway | Documented, on by default | The `gke-l7-global-external-managed`, `gke-l7-regional-external-managed` and `gke-l7-rilb` classes [create Application Load Balancers](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gateway-api), and Google Cloud documents `X25519MLKEM768` for those load balancers as ["enabled by default since October 2026"](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls). An SSL policy can defer it. |
| HAProxy | Documented for HAProxy builds, not confirmed for the ingress controller | [HAProxy writes](https://www.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy) that HAProxy Enterprise 3.2 and later and HAProxy Community 3.3 and later support hybrid key exchange, but only "when HAProxy is built by us", for Enterprise or the Community Performance Packages. The post does not mention the Kubernetes ingress controller image. |
| Cilium | Not by default | Cilium 1.20.5 ships Envoy 1.39.6 for Ingress and Gateway API, whose default curves are `X25519` and `P-256`. I found no Cilium setting or documentation for the hybrid group. |
| Kong, Contour, Apache APISIX, Emissary | Not confirmed | No documentation found while writing this guide. Check the vendor docs and test. |
| [ingress-nginx](https://github.com/kubernetes/ingress-nginx) | Retired | The repository was archived on 24 March 2026 and the project says there will be no further releases or security fixes. Migrate rather than configure. |

### Traefik

Traefik terminates TLS with the Go standard library and keeps the Go defaults for any TLS option
you do not set. Per its documentation, without any TLS option it already negotiates a hybrid key
exchange with every TLS 1.3 client that offers one, and other clients connect with a classical
one. **For most clusters the right change is none.** Verify with the OpenSSL command above, and
do not set `curvePreferences` unless you need to, because each option you set replaces the Go
default for that option.

To go further and **require** a post-quantum key exchange, which refuses every client that
cannot offer one, including all TLS 1.2 clients, use the example from Traefik's documentation:

```yaml
apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: default          # the name "default" applies to routers without their own TLS option
  namespace: default
spec:
  minVersion: VersionTLS13
  curvePreferences:
    - X25519MLKEM768
    - SecP256r1MLKEM768
    - SecP384r1MLKEM1024
```

I tested this example with Traefik 3.7.19. It refused X25519-only and TLS 1.2 clients and accepted
`X25519MLKEM768` and `SecP384r1MLKEM1024`.

Check your client mix before you do this. Older operating systems, older Java runtimes and tools
built on older TLS libraries only offer classical curves and will be refused. From Traefik v3.7.21
and v3.8.1, Traefik logs a warning when a `curvePreferences` list contains no post-quantum group.
It logs it at WARN, and Traefik's default log level is ERROR, so set `log.level` to WARN or lower to
see it. I checked this in Traefik's source and on v3.8.1, where the warning reads
"curvePreferences contains no post-quantum key exchange". Traefik 3.7.19 and 3.8.0 do not have it.

### Istio ingress gateway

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
        ecdhCurves:
          - X25519MLKEM768
          - X25519
```

The `ecdhCurves` field needs Istio 1.32 or newer, whose Envoy already offers `X25519MLKEM768`
by default, so on 1.32 you can also leave the field out. Set it when you want a fixed list, and
keep a classical group in it as above. Apply it to a test gateway and run the OpenSSL check above
before you roll it out.

### NGINX based controllers

There is no setting to flip when the image is built with OpenSSL 3.5 or later, the group is on
by default. Check the image and version you run against the NGINX post linked in the table, then
verify with OpenSSL. If you set `ssl_ecdh_curve` yourself, make sure `X25519MLKEM768` is in it.

The OpenSSL test shows what one client gets. To see what your real clients negotiate, add
[`$ssl_curve`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_curve) to the
access log format. It needs nginx 1.21.5 and OpenSSL 3.0 or later, and logs the group of each
request's TLS connection, or `-` for plain HTTP. Each controller takes the format in its own
setting, and each setting replaces the whole format, so start from the format you log today:

- **ingress-nginx:** the [`log-format-upstream`](https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/#log-format-upstream)
  key of the controller ConfigMap.
- **NGINX Ingress Controller:** the [`log-format`](https://docs.nginx.com/nginx-ingress-controller/configuration/global-configuration/configmap-resource/)
  key of the controller ConfigMap.
- **NGINX Gateway Fabric:** `spec.logging.accessLog.format` in the
  [`NginxProxy`](https://docs.nginx.com/nginx-gateway-fabric/how-to/data-plane-configuration/)
  resource, from NGINX Gateway Fabric 2.3.0. NGINX runs in a pod of its own for each Gateway.

Append `curve=$ssl_curve`, check that your log parser accepts the extra field, and count the
values in the output of the pod that runs NGINX:

```sh
kubectl logs -n <namespace> <nginx-pod> | grep -o 'curve=[^ ]*' | sort | uniq -c
```

I ran the nginx from each image with this log format. The NGINX Ingress Controller 5.8.1 and
NGINX Gateway Fabric 2.9.2 images log the hybrid group as `X25519MLKEM768`. ingress-nginx v1.15.1
runs nginx 1.27.1 and logs the same group by its number, `0x11ec`. Values such as `X25519` or
`prime256v1` are clients that a list with only post-quantum groups would refuse. A line is a
request, not a client, so look at the user agents behind those values. Count a week of logs, so
that weekly jobs show up, from your log collection: `kubectl logs` returns only what the node
still keeps.

## Rollout notes

- **Larger ClientHello.** The hybrid key exchanges add about 1.2 KB to the first handshake message, per
  Traefik's documentation, which can affect network equipment that inspects TLS traffic. Roll out to a
  staging path first and watch handshake error rates.
- **Terminating elsewhere.** If a cloud load balancer or CDN terminates TLS in front of the
  cluster, enable it there as well. This guide's settings only cover connections that end at your
  ingress.
- **Inside the cluster.** Traffic between pods is separate. Service mesh mTLS and database
  connections have their own settings, see [service mesh mTLS](/guides/service-mesh) and
  [encryption between nodes and clusters](/guides/node-and-cluster-encryption).

## Related

- [Migration overview](/guides/migration-overview)
- [TLS settings per controller](/guides/tls-settings)
- [Which controllers pqc-check and the policies cover](/guides/controller-matrix)
