---
title: Redis and Valkey
topic: Database
covers: Redis 8.12 and later with tls-groups, and Valkey, both with OpenSSL
lead: >-
  Redis and Valkey take the hybrid key exchange from OpenSSL 3.5 by default. Make sure your images
  ship it, do not narrow the groups, and test what your servers negotiate.
rules: []
guides: [databases-and-brokers, hybrid-key-exchange, backend-tls]
listed-on: [databases-and-brokers]
---

# Introduction

## The issue

Data stores often hold the data that must stay confidential longest. Redis and Valkey both use
OpenSSL for TLS, and OpenSSL 3.5 changed its defaults: "The default TLS supported groups list has
been changed to include and prefer hybrid PQC KEM groups", and the default keyshares now "offer
X25519MLKEM768" and X25519, per its
[release notes](https://github.com/openssl/openssl/blob/master/NEWS.md).

[Redis](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/) added
`tls-groups` in 8.12: "When tls-groups is unset, OpenSSL uses its default list." Setting it
replaces that list. [Valkey](https://valkey.io/topics/tls/) says "Valkey has no directive for key
exchange groups" and "A Valkey server built with OpenSSL 3.5 or later uses it with any client that
supports it, without extra configuration."

So the key exchange depends on the OpenSSL in the image, and on Redis, on `tls-groups`. Which
OpenSSL an image ships is up to the image. No resource of the Kubernetes operators the website
covers shows the groups, so the checks here do not cover Redis or Valkey.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Check the image's OpenSSL

Find which OpenSSL your Redis or Valkey image is built with. With 3.5 or later, the hybrid group is
on by default. With an older one, upgrade the image.

## Leave the groups open

On Redis, leave `tls-groups` unset with OpenSSL 3.5, or put `X25519MLKEM768` first and keep a
classical group after it for clients without it:

```text
tls-groups X25519MLKEM768:X25519
```

Valkey has no setting to get wrong.

## Mind the clients

The hybrid group needs both sides. Client libraries built on an OpenSSL older than 3.5 connect
with a classical group, so check the clients that carry the most sensitive data.

## Verify

Test the server from where your clients connect, with OpenSSL 3.5 or newer:

```sh
openssl s_client -connect redis.example.com:6379 -tls1_3 \
  -groups X25519MLKEM768 </dev/null 2>&1 | grep -i negotiated
```

`Negotiated TLS1.3 group: X25519MLKEM768` means the server supports it. Repeat with
`-groups X25519` to see what a client without post-quantum support gets.
