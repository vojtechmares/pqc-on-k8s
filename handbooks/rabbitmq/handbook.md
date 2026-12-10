---
title: RabbitMQ
topic: Message broker
covers: RabbitMQ on the RabbitMQ Cluster Operator, ssl_options.versions and the Erlang/OTP in the image
lead: >-
  RabbitMQ's key exchange is Erlang/OTP's, and whether it offers a hybrid group by default is not
  confirmed. Keep TLS 1.3 in your configuration, and test what your brokers negotiate.
rules: [PQC009]
guides: [databases-and-brokers, hybrid-key-exchange, backend-tls, kyverno-policies, cli]
listed-on: [databases-and-brokers]
---

# Introduction

## The issue

Message broker traffic often carries the data that must stay confidential longest. RabbitMQ's TLS
is Erlang/OTP's, and whether the Erlang/OTP in the RabbitMQ image offers a hybrid group by default
was not confirmed while the website's guides were written.

What a RabbitMQ resource can get wrong is the TLS version, as the hybrid groups need TLS 1.3. The
[RabbitMQ TLS guide](https://www.rabbitmq.com/docs/ssl) limits versions with
`ssl_options.versions.N` in `rabbitmq.conf`, which the RabbitMQ Cluster Operator takes in
`spec.rabbitmq.additionalConfig`. A list without `tlsv1.3` rules the hybrid groups out, whatever
Erlang/OTP supports.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Keep TLS 1.3 enabled

If you list versions, include `tlsv1.3`:

```yaml
apiVersion: rabbitmq.com/v1beta1
kind: RabbitmqCluster
metadata:
  name: broker
spec:
  rabbitmq:
    additionalConfig: |
      ssl_options.versions.1 = tlsv1.3
      ssl_options.versions.2 = tlsv1.2
```

## Verify

Test the AMQPS listener from where your clients connect, with OpenSSL 3.5 or newer:

```sh
openssl s_client -connect broker.example.com:5671 -tls1_3 \
  -groups X25519MLKEM768 </dev/null 2>&1 | grep -i negotiated
```

`Negotiated TLS1.3 group: X25519MLKEM768` means the broker supports it. Repeat with
`-groups X25519` to see what a client without post-quantum support gets.

## Decide where it is missing

If the test shows no hybrid group, check the Erlang/OTP version in your RabbitMQ image and its
documentation for the hybrid groups. Track that version with each RabbitMQ upgrade and test again,
starting with the queues that carry data that must stay confidential for years.

## Keep it checked

`pqc-check` and the opt-in Kyverno policy report `PQC009` for a `RabbitmqCluster` whose
`ssl_options.versions` lines leave out `tlsv1.3`. Neither can see the Erlang/OTP in the image.

```sh
pqc-check                           # read-only, the current context
kubectl apply -f policy/kyverno/data/rabbitmq-tls13.yaml
kubectl apply -f policy/kyverno/data/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
