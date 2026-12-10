---
title: CloudNativePG
topic: Database
covers: PostgreSQL on CloudNativePG, ssl_groups, TLS versions and the operator's certificates
lead: >-
  PostgreSQL 18 replaces OpenSSL's groups with its own classical list, so it offers no hybrid key
  exchange until you set one. CloudNativePG already requires TLS 1.3, which makes the change one
  parameter.
rules: [PQC009]
guides: [databases-and-brokers, hybrid-key-exchange, backend-tls, certificate-keys, kyverno-policies, cli]
listed-on: [databases-and-brokers]
---

# Introduction

## The issue

Database traffic often carries the data that must stay confidential longest. PostgreSQL decides
its key exchange groups itself: the
[PostgreSQL 18 documentation](https://www.postgresql.org/docs/18/runtime-config-connection.html)
says of `ssl_groups`, "The default is X25519:prime256v1." That replaces whatever OpenSSL would
offer, so a PostgreSQL 18 server offers no hybrid group until you list one. Older versions have
`ssl_ecdh_curve`, which takes a single curve.

[CloudNativePG](https://cloudnative-pg.io/docs/1.30/postgresql_conf/) sets
`ssl_min_protocol_version` and `ssl_max_protocol_version` to `TLSv1.3` by default, which the
hybrid groups need, and lets you set `ssl_groups`, which is not among its fixed parameters. The
group also needs OpenSSL 3.5 or newer in the image.

CloudNativePG's own CA and server certificates use ECDSA P-256 keys, which the baseline profile
accepts and the strict profile, P-384 only, does not.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Set ssl_groups

Put `X25519MLKEM768` first, and keep `X25519` and `prime256v1` for clients without it:

```yaml
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: db
spec:
  instances: 3
  imageName: ghcr.io/cloudnative-pg/postgresql:18
  postgresql:
    parameters:
      ssl_groups: X25519MLKEM768:X25519:prime256v1
```

## Check the image's OpenSSL

`X25519MLKEM768` needs OpenSSL 3.5 or newer in the image. Which OpenSSL an image ships is up to the
image, so check yours. Clients need it too: a client without the hybrid group connects with
`X25519` or `prime256v1`.

## Keep TLS 1.3

Leave `ssl_max_protocol_version` at `TLSv1.3`. A lower maximum rules the hybrid groups out.

## Choose the certificate keys

For the strict profile, provide your own CA and server certificates with ECDSA P-384 keys in
`spec.certificates`, for example from cert-manager Certificates with `privateKey` set.

## Verify

Test from where your applications connect, with OpenSSL 3.5 or newer:

```sh
openssl s_client -connect db-rw.example.svc:5432 -starttls postgres \
  -groups X25519MLKEM768 </dev/null 2>&1 | grep -i negotiated
```

## Keep it checked

`pqc-check` and the opt-in Kyverno policy report `PQC009` for a `Cluster` whose `ssl_groups`, or
`ssl_ecdh_curve`, is unset or has no hybrid group, or whose `ssl_max_protocol_version` is below
`TLSv1.3`. Neither can see the TLS library in the image.

```sh
pqc-check                           # read-only, the current context
kubectl apply -f policy/kyverno/data/cnpg-ssl-groups.yaml
kubectl apply -f policy/kyverno/data/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
