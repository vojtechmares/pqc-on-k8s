---
title: Hybrid post-quantum key exchange on your ingress
description: Enable X25519MLKEM768 on Kubernetes ingress controllers and Gateway API implementations, verify it, and see which controllers document support.
section: Hardening
order: 2
accent: lilac
---

## What to enable

The recommended key exchange for TLS 1.3 today is the hybrid group **`X25519MLKEM768`**. It runs
classical X25519 and the post-quantum ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final))
side by side and combines the results, so the connection stays secure if either one holds.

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
| [Traefik](https://doc.traefik.io/traefik/security/tls-algorithms/) | Documented, on by default | Built on Go, so it negotiates the hybrid exchange with TLS 1.3 clients that offer it. `X25519MLKEM768` is in the Go defaults since Go 1.24. Setting `curvePreferences` replaces that default list, see below. |
| [NGINX Ingress Controller and NGINX Gateway Fabric](https://blog.nginx.org/blog/pqc-nginx) | Documented | "NGINX Open Source supports it by default when it uses OpenSSL 3.5 or later." Which OpenSSL your image uses depends on the image variant and version, see the NGINX post. |
| Istio ingress gateway | Vendor documented, upstream not confirmed | [Solo.io](https://www.solo.io/blog/post-quantum-cryptography-istio-what-works-today-how-to-enforce) describes enforcing post-quantum key exchange on Istio 1.27 and later. The Istio `Gateway` API has an [`ecdhCurves` field](https://istio.io/latest/docs/reference/config/networking/gateway/) per server. |
| [Envoy Gateway](https://gateway.envoyproxy.io/docs/api/extension_types/) | Field exists, support not confirmed | `ClientTrafficPolicy` has an `ecdhCurves` setting. I found no official statement on `X25519MLKEM768`. |
| Kong, HAProxy, Contour, Cilium, Apache APISIX, Emissary, GKE Gateway | Not confirmed | No documentation found while writing this guide. Check the vendor docs and test. |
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

Check your client mix before you do this. Older operating systems, older Java runtimes and tools
built on older TLS libraries only offer classical curves and will be refused. Traefik logs a
warning when a `curvePreferences` list contains no post-quantum group.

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

Whether your Istio and Envoy build accepts `X25519MLKEM768` in `ecdhCurves` depends on the
version. Apply it to a test gateway and run the OpenSSL check above before you roll it out.

### NGINX based controllers

There is no setting to flip when the image is built with OpenSSL 3.5 or later, the group is on
by default. Check the image and version you run against the NGINX post linked in the table, then
verify with OpenSSL. If you set `ssl_ecdh_curve` yourself, make sure `X25519MLKEM768` is in it.

## Rollout notes

- **Larger ClientHello.** The hybrid key exchanges add about 1.2 KB to the first handshake message, per
  Traefik's documentation, which can affect network equipment that inspects TLS traffic. Roll out to a
  staging path first and watch handshake error rates.
- **Terminating elsewhere.** If a cloud load balancer or CDN terminates TLS in front of the
  cluster, enable it there as well. This guide's settings only cover connections that end at your
  ingress.
- **Inside the cluster.** Traffic between pods is separate. Service mesh mTLS and database
  connections have their own settings.

## Related

- [Migration overview](/guides/migration-overview/)
- [TLS settings per controller](/guides/tls-settings/)
- [Which controllers pqc-check and the policies cover](/guides/controller-matrix/)
