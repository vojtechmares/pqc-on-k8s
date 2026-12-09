---
title: AWS Load Balancer Controller
topic: Cloud load balancer and ingress controller
covers: ALB Ingress, NLB Services, IngressClassParams and Gateway API LoadBalancerConfiguration
lead: >-
  AWS offers hybrid post-quantum key exchange in its PQ security policies, but the AWS Load
  Balancer Controller picks a classical one unless told otherwise. Set the policy everywhere the
  controller reads it.
rules: [PQC009]
guides: [cloud-load-balancers, hybrid-key-exchange, kyverno-policies, cli]
listed-on: [cloud-load-balancers, controller-matrix]
---

# Introduction

## The issue

When an AWS load balancer terminates TLS, its security policy decides the key exchange, not
anything in your cluster. The Elastic Load Balancing documentation says
"[Security policies with PQ in their names offer hybrid post-quantum key exchange.](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)"
`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` is the default in the AWS console.

The console default is not what you get from Kubernetes. The
[AWS Load Balancer Controller](https://kubernetes-sigs.github.io/aws-load-balancer-controller/)
uses `ELBSecurityPolicy-2016-08` when nothing sets a policy, and that policy has no post-quantum
key exchange. Every ALB Ingress, NLB Service and Gateway gets it for which nothing sets a policy:
not the resource, its `IngressClassParams`, nor the controller flag.
Certificates usually come from AWS Certificate Manager, not cert-manager, so this handbook is
about the key exchange only.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Pick a PQ policy

Choose a security policy with `PQ` in its name that keeps the TLS versions and ciphers your
clients need: `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`,
`ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`, `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`, or one of the
FIPS variants. Clients without a hybrid group still connect with a classical one.

The CNSA 2.0 interop policies also have `PQ` in their names, but "use ML-KEM-1024 for key
exchange. They do not use hybrid key exchange groups such as X25519MLKEM768."

## Set it where the controller reads it

| Where | Setting |
| --- | --- |
| `Ingress` (ALB) | Annotation `alb.ingress.kubernetes.io/ssl-policy` |
| `IngressClassParams` | `spec.sslPolicy`, for every Ingress of the class |
| `Service` (NLB with a TLS listener) | Annotation `service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy` |
| Gateway API `LoadBalancerConfiguration` | `spec.listenerConfigurations[].sslPolicy` |
| The controller | Flag `--default-ssl-policy`, for everything that sets nothing |

```yaml
metadata:
  annotations:
    alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:eu-west-1:...
    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09
```

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

## Keep it checked

`pqc-check` and the opt-in policies in `policy/kyverno/cloud/` report `PQC009` for an HTTPS ALB
`Ingress` or a TLS NLB `Service` without a `-PQ-` policy annotation, and an `IngressClassParams` or
`LoadBalancerConfiguration` with a classical policy. An Ingress without the annotation is flagged
even when another setting covers it, as a single resource cannot show that.

```sh
pqc-check                           # read-only, the current context
kubectl apply -k policy/kyverno/cloud
```
