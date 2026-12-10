---
title: Certificate key choices with cert-manager
description: What cert-manager does when privateKey is not set, which keys the baseline and strict profiles accept, and how to fix Certificates, Ingresses and Gateways.
section: Hardening
order: 3
---

## The silent default

If a cert-manager `Certificate` has no `spec.privateKey`, cert-manager generates an **RSA 2048**
key. The same is true for an Ingress or Gateway that asks cert-manager for a certificate through
annotations but does not set `cert-manager.io/private-key-algorithm`. Nothing in the cluster tells
you, which is why the checks in this repository treat "not set" as "RSA 2048".

The defaults from the [cert-manager API reference](https://cert-manager.io/docs/reference/api-docs/)
and [annotations reference](https://cert-manager.io/docs/reference/annotations/):

| Field | Allowed values | Default |
| --- | --- | --- |
| `algorithm` | `RSA`, `ECDSA`, `Ed25519` | `RSA` |
| `size` for RSA | `2048`, `4096`, `8192` | `2048` |
| `size` for ECDSA | `256`, `384`, `521` | `256` |
| `size` for Ed25519 | ignored | none |
| `encoding` | `PKCS1`, `PKCS8` | `PKCS1` |
| `rotationPolicy` | `Never`, `Always` | `Always` since cert-manager 1.18, `Never` before |

ECDSA sizes are curve sizes: `256` is P-256, `384` is P-384 and `521` is P-521.

## What the two profiles accept

| Key | Baseline profile | Strict profile |
| --- | --- | --- |
| RSA 2048 or less, or nothing set | **Flagged** | Flagged |
| RSA 4096 or 8192 | Passes | Flagged |
| ECDSA P-256 (also the ECDSA default) | Passes | Flagged |
| ECDSA P-384 | Passes | **Passes** |
| ECDSA P-521 | Passes | Flagged |
| Ed25519 | Passes | Flagged |

The **baseline** profile is the minimum bar: no RSA keys of 2048 bits or less. It is the default
in both the policies and the CLI.

The **strict** profile is opinionated. It allows only ECDSA with the P-384 curve and is opt-in. It
is a good fit when you want one key type everywhere. It
rejects RSA 4096 and Ed25519 on purpose, so check that your issuer and every client accept P-384
before you enforce it. Public ACME CAs differ in which key types they accept.

> ECDSA P-384 and RSA 4096 are **not** post-quantum. They are the better classical choices. The
> cert-manager `algorithm` field has no post-quantum option today, and
> [Traefik's documentation](https://doc.traefik.io/traefik/security/tls-algorithms/) notes that
> public certificate authorities do not issue ML-DSA certificates yet. The post-quantum step
> available now is [hybrid key exchange](/guides/hybrid-key-exchange).

## Fix a Certificate

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: web
  namespace: prod
spec:
  secretName: web-tls
  dnsNames:
    - app.example.com
  issuerRef:
    name: letsencrypt
    kind: ClusterIssuer
  privateKey:
    algorithm: ECDSA
    size: 384
    rotationPolicy: Always   # generate a new key at every issuance, the default since 1.18
```

Changing `privateKey` on an existing Certificate does not touch the current Secret until
cert-manager issues again. Check with `cmctl status certificate web -n prod`, and force
re-issuance with `cmctl renew web -n prod`. Then run `pqc-check --inspect-secrets` to confirm that
the Secret really holds the new key.

## Fix an Ingress or Gateway

When cert-manager creates the Certificate from annotations, set the key there:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
    cert-manager.io/private-key-algorithm: ECDSA
    cert-manager.io/private-key-size: "384"
spec:
  tls:
    - hosts: [app.example.com]
      secretName: web-tls
```

The same annotations work on a Gateway. cert-manager documents them for
[Ingress](https://cert-manager.io/docs/usage/ingress/) and
[Gateway](https://cert-manager.io/docs/usage/gateway/). Annotation values are strings, so quote the
size. I tested both with cert-manager 1.21.3: with these annotations the Certificate gets an ECDSA
P-384 `privateKey`, and the issued key is P-384. Without them the key is RSA 2048, and so is one
from `kubernetes.io/tls-acme: "true"` with a default issuer. I did not test ListenerSet.

## Annotations that do nothing

cert-manager's documentation describes annotations on Ingress and Gateway resources. It does
**not** describe reading certificate annotations from an `HTTPRoute`, a Traefik `IngressRoute`, a
Contour `HTTPProxy` or the other controller specific resources. Annotations there are not an
error, they simply have no effect, which can leave you believing a key size is set when it is not.
In my test, annotations on an HTTPRoute created no Certificate at all.

The policies and the CLI warn about them (rule `PQC003`). For these resources, create a
`Certificate` with the key you want and reference its Secret from the route or proxy.

## Related

- [Kyverno policies](/guides/kyverno-policies) to block weak keys at admission
- [`pqc-check`](/guides/cli) to find them in a running cluster
