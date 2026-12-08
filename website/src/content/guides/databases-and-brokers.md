---
title: Databases and message brokers
description: Hybrid post-quantum key exchange for PostgreSQL with CloudNativePG, Kafka with Strimzi, RabbitMQ, Redis and Valkey on Kubernetes, what each server offers by default, and what the checks flag.
section: Hardening
order: 12
---

## The short answer

Database and broker traffic often carries the data that must stay confidential longest. Whether
it gets a hybrid key exchange depends on two things: the TLS library in the image, and whether the
server overrides that library's default groups.

| Server | Default | To get `X25519MLKEM768` |
| --- | --- | --- |
| PostgreSQL 18 | `ssl_groups` is `X25519:prime256v1`, so no hybrid group | Set `ssl_groups`, with OpenSSL 3.5 or newer in the image. |
| Kafka | The JDK's groups | JDK 27, which prefers it by default. |
| RabbitMQ | Erlang/OTP's groups | Not confirmed. |
| Redis 8.12 and later | OpenSSL's default unless `tls-groups` is set | OpenSSL 3.5 or newer. |
| Valkey | OpenSSL's default, with no setting | OpenSSL 3.5 or newer. |

OpenSSL 3.5 changed its defaults: "The default TLS supported groups list has been changed to
include and prefer hybrid PQC KEM groups", and "The default TLS keyshares have been changed to
offer X25519MLKEM768 and and X25519", see its
[release notes](https://github.com/openssl/openssl/blob/master/NEWS.md). Which OpenSSL an image
ships is up to the image, so check it there.

## PostgreSQL and CloudNativePG

PostgreSQL decides the groups itself. The
[PostgreSQL 18 documentation](https://www.postgresql.org/docs/18/runtime-config-connection.html)
says of `ssl_groups`: "The default is X25519:prime256v1." That replaces whatever OpenSSL would
offer, so a PostgreSQL 18 server offers no hybrid group until you list one. Older versions have
`ssl_ecdh_curve`, which takes one curve.

[CloudNativePG](https://cloudnative-pg.io/docs/1.30/postgresql_conf/) sets
`ssl_min_protocol_version` and `ssl_max_protocol_version` to `TLSv1.3` by default and lets you
set `ssl_groups`, which is not among its fixed parameters:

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

`X25519MLKEM768` needs OpenSSL 3.5 or newer in the image. Keep `X25519` and `prime256v1` for
clients without it. CloudNativePG's own CA and
server certificates use ECDSA P-256 keys, which the baseline profile accepts and the strict
profile does not; provide your own with `spec.certificates` for P-384.

## Kafka and Strimzi

Kafka uses Java's TLS. [JEP 527](https://openjdk.org/jeps/527), delivered in JDK 27, adds the
hybrid groups, and "By default, the JDK's TLS 1.3 implementation will place the X25519MLKEM768
hybrid scheme at the front of that list". Earlier JDKs have no hybrid group, and I did not
confirm which JDK the Strimzi images use.

What a Kafka resource can get wrong is the TLS version, because the hybrid groups need TLS 1.3.
[Strimzi](https://strimzi.io/docs/operators/latest/configuring.html) manages the broker's `ssl.`
settings, but forwards "Any ssl configuration for supported TLS versions and cipher suites" from
`spec.kafka.config`. Leave `ssl.enabled.protocols` unset, or include `TLSv1.3`:

```yaml
spec:
  kafka:
    config:
      ssl.enabled.protocols: TLSv1.3,TLSv1.2
      ssl.protocol: TLSv1.3
```

Strimzi creates its cluster and clients CAs itself. I did not confirm the key type it uses, and
the CLI does not read those Secrets.

## RabbitMQ

The [RabbitMQ TLS guide](https://www.rabbitmq.com/docs/ssl) limits versions with
`ssl_options.versions.N` in `rabbitmq.conf`, which the
[RabbitMQ Cluster Operator](https://www.rabbitmq.com/kubernetes/operator/using-operator) takes in
`spec.rabbitmq.additionalConfig`. If you list versions, include `tlsv1.3`:

```yaml
spec:
  rabbitmq:
    additionalConfig: |
      ssl_options.versions.1 = tlsv1.3
      ssl_options.versions.2 = tlsv1.2
```

Whether the Erlang/OTP in the RabbitMQ image offers a hybrid group by default I did not confirm.

## Redis and Valkey

[Redis](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/) added
`tls-groups` in 8.12: "When tls-groups is unset, OpenSSL uses its default list." Leave it unset
with OpenSSL 3.5, or put `X25519MLKEM768` first.

[Valkey](https://valkey.io/topics/tls/) says "Valkey has no directive for key exchange groups"
and "A Valkey server built with OpenSSL 3.5 or later uses it with any client that supports it,
without extra configuration."

Neither shows the groups in a Kubernetes resource the operators here define, so the checks do not
cover them. Test the server instead:

```sh
openssl s_client -connect redis.example.com:6379 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -i negotiated
```

## What the tools here check

| Rule | Checks |
| --- | --- |
| `PQC009` | A CloudNativePG `Cluster` whose `ssl_groups` (or `ssl_ecdh_curve`) is unset or has no hybrid group, or whose `ssl_max_protocol_version` is below `TLSv1.3`. |
| `PQC009` | A Strimzi `Kafka` whose `ssl.enabled.protocols` leaves out `TLSv1.3`. |
| `PQC009` | A `RabbitmqCluster` whose `ssl_options.versions` lines leave out `tlsv1.3`. |

None of them can see the TLS library in the image. The Kyverno policies are opt-in, in
`policy/kyverno/data/`.

## Related

- [Hybrid key exchange on your ingress](/guides/hybrid-key-exchange/)
- [Backend TLS](/guides/backend-tls/)
