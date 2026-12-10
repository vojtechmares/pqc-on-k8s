---
title: Strimzi
topic: Message broker
covers: Apache Kafka on Strimzi, its TLS versions and the JDK in the broker image
lead: >-
  Kafka uses Java's TLS, and Java gets the hybrid key exchange with JDK 27. Keep TLS 1.3 in your
  Kafka resources so the brokers can use it, and find out which JDK your images run.
rules: [PQC009]
guides: [databases-and-brokers, hybrid-key-exchange, backend-tls, kyverno-policies, cli]
listed-on: [databases-and-brokers]
---

# Introduction

## The issue

Message broker traffic often carries the data that must stay confidential longest. Kafka uses
Java's TLS, so its key exchange is the JDK's. [JEP 527](https://openjdk.org/jeps/527), delivered
in JDK 27, adds the hybrid groups, and "By default, the JDK's TLS 1.3 implementation will place the
X25519MLKEM768 hybrid scheme at the front of that list". Earlier JDKs have no hybrid group. Which
JDK the Strimzi images use was not confirmed.

What a Kafka resource can get wrong is the TLS version, as the hybrid groups need TLS 1.3.
[Strimzi](https://strimzi.io/docs/operators/latest/configuring.html) manages the broker's `ssl.`
settings, but forwards "Any ssl configuration for supported TLS versions and cipher suites" from
`spec.kafka.config`. An `ssl.enabled.protocols` without `TLSv1.3` rules the hybrid groups out, even
on JDK 27.

Strimzi creates its cluster and clients CAs itself. Their key type was not confirmed, and the CLI
does not read those Secrets.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Keep TLS 1.3 enabled

Leave `ssl.enabled.protocols` unset, or include `TLSv1.3`:

```yaml
# the Kafka resource
spec:
  kafka:
    config:
      ssl.enabled.protocols: TLSv1.3,TLSv1.2
      ssl.protocol: TLSv1.3
```

## Find the JDK

Check which JDK your Strimzi broker images run. The hybrid group arrives with JDK 27, on the
brokers and on every Java client: both sides must offer it. Clients without it still connect with a
classical group.

## Check the CA keys

Strimzi creates its cluster and clients CAs itself, and `pqc-check` does not read them. Take each
CA certificate from the Secret Strimzi keeps it in, and read its key type with
`openssl x509 -noout -text`. RSA keys of 2048 bits or less are flagged by the baseline profile. They sign rather than protect
recorded traffic, so this is hygiene and preparation.

## Verify

Test a TLS listener from where your clients connect, with OpenSSL 3.5 or newer:

```sh
openssl s_client -connect kafka.example.com:9093 -tls1_3 \
  -groups X25519MLKEM768 </dev/null 2>&1 | grep -i negotiated
```

## Keep it checked

`pqc-check` and the opt-in Kyverno policy report `PQC009` for a `Kafka` whose
`ssl.enabled.protocols` leaves out `TLSv1.3`. Neither can see the JDK in the image.

```sh
pqc-check                           # read-only, the current context
kubectl apply -f policy/kyverno/data/strimzi-kafka-tls13.yaml
kubectl apply -f policy/kyverno/data/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
