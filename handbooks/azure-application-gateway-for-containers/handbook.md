---
title: Azure Application Gateway for Containers
topic: Cloud load balancer
covers: Application Gateway for Containers and its predefined TLS policies, from AKS
lead: >-
  Application Gateway for Containers negotiates only the classical curves P-384 and P-256. For
  traffic that must stay confidential for years, end TLS behind it, at a controller that offers the
  hybrid group.
rules: []
guides: [cloud-load-balancers, hybrid-key-exchange]
listed-on: [cloud-load-balancers]
---

# Introduction

## The issue

When a cloud load balancer terminates TLS, its policy decides the key exchange, not your ingress
controller.
[Application Gateway for Containers](https://learn.microsoft.com/en-us/azure/application-gateway/for-containers/tls-policy)
has two predefined TLS policies, `2023-06`, the default, and `2023-06-S`. Both list the elliptical
curves P-384 and P-256, and "Protocol versions, ciphers, and elliptical curves not specified in the
table above aren't supported and won't be negotiated." No post-quantum option was found.

So every connection that ends at Application Gateway for Containers gets a classical key exchange,
whatever runs behind it. That matters for traffic that must stay confidential for years, which
someone can record today and decrypt once the key exchange is broken.

The tools here do not check it, because both predefined policies offer only classical curves.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Find the long-lived traffic

List the hosts behind Application Gateway for Containers and mark those whose data must stay
confidential for years. For the rest, the classical key exchange protects against everyone who
cannot break it today.

## End TLS behind it

For the marked traffic, do not end TLS at Application Gateway for Containers. Terminate it behind
the load balancer, at a controller in the cluster that offers `X25519MLKEM768`. Several do by
default: Traefik, NGINX built with OpenSSL 3.5 or later, and, per its source code, the Istio
ingress gateway from 1.32.
Each has its own handbook in this series. Recheck Microsoft's TLS policy page when you review
the migration: a predefined policy with a hybrid group would change the answer.

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::
