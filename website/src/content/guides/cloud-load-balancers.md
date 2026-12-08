---
title: Cloud load balancers
description: Which TLS policies of AWS, Google Cloud and Azure load balancers offer a hybrid post-quantum key exchange, how to set them from Kubernetes, and what the checks flag.
section: Hardening
order: 11
---

## The short answer

When a cloud load balancer terminates TLS, its policy decides the key exchange, not your ingress
controller:

- **AWS** offers hybrid post-quantum key exchange in security policies with `PQ` in their names.
  The AWS Load Balancer Controller does not pick one for you.
- **Google Cloud** has had post-quantum key exchange on by default for client connections since
  October 2026.
- **Azure** Application Gateway for Containers lists only the curves P-384 and P-256.

## AWS

The Elastic Load Balancing documentation says
"[Security policies with PQ in their names offer hybrid post-quantum key exchange.](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)"
Examples are `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, the default in the console,
`ELBSecurityPolicy-TLS13-1-2-PQ-2025-09` and `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`, and FIPS
variants. The CNSA 2.0 interop policies also have `PQ` in their names, but "use ML-KEM-1024 for
key exchange. They do not use hybrid key exchange groups such as X25519MLKEM768."

The console default is not what you get from Kubernetes. The
[AWS Load Balancer Controller](https://kubernetes-sigs.github.io/aws-load-balancer-controller/)
uses `ELBSecurityPolicy-2016-08` when nothing sets a policy, which has no post-quantum key
exchange. Set it where the controller reads it:

| Where | Setting |
| --- | --- |
| `Ingress` (ALB) | Annotation `alb.ingress.kubernetes.io/ssl-policy`. |
| `IngressClassParams` | `spec.sslPolicy`, for every Ingress of the class. |
| `Service` (NLB with a TLS listener) | Annotation `service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy`. |
| Gateway API `LoadBalancerConfiguration` | `spec.listenerConfigurations[].sslPolicy`. |
| The controller | Flag `--default-ssl-policy`, for everything that sets nothing. |

```yaml
metadata:
  annotations:
    alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:eu-west-1:111122223333:certificate/...
    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09
```

Clients without a hybrid group still connect with a classical one, so switching is safe for
compatibility as long as the new policy keeps the TLS versions and ciphers your clients need.

## Google Cloud

The [post-quantum TLS documentation](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls)
says post-quantum key exchange "has been enabled by default since October 2026" for load balancers
with no SSL policy, or with an SSL policy without a post-quantum key exchange setting. It applies
to "connections between the client and the load balancer" only. An SSL policy can set
`post-quantum-key-exchange` to `DEFERRED` to delay it until October 2027.

From GKE, an SSL policy is attached with a `FrontendConfig` or a `GCPGatewayPolicy`. They name the
policy, and its settings live in Google Cloud, so the checks here cannot see them. Check the
policy with `gcloud compute ssl-policies describe`.

## Azure

[Application Gateway for Containers](https://learn.microsoft.com/en-us/azure/application-gateway/for-containers/tls-policy)
has two predefined TLS policies, `2023-06`, the default, and `2023-06-S`. Both list the
elliptical curves P-384 and P-256, and "Protocol versions, ciphers, and elliptical curves not
specified in the table above aren't supported and won't be negotiated." I found no post-quantum
option. For traffic that must stay confidential for years, terminate TLS behind the load balancer
with a controller that offers `X25519MLKEM768`, see
[hybrid key exchange](/guides/hybrid-key-exchange/).

## What the tools here check

| Rule | Checks |
| --- | --- |
| `PQC009` | An ALB `Ingress` with an HTTPS listener whose `ssl-policy` annotation is missing or has no `-PQ-` in its name. |
| `PQC009` | A `Service` with an NLB TLS listener whose `ssl-negotiation-policy` annotation is missing or has no `-PQ-`. |
| `PQC009` | An `IngressClassParams` or `LoadBalancerConfiguration` that sets a policy without `-PQ-`. |

An ALB Ingress without the annotation is flagged even when an `IngressClassParams` or the
controller flag sets a policy, because a single resource cannot show either. Only Ingresses with
the class `alb` are checked. The Kyverno policies are opt-in, in `policy/kyverno/cloud/`.

## Related

- [Hybrid key exchange on your ingress](/guides/hybrid-key-exchange/)
- [TLS versions and cipher suites](/guides/tls-settings/)
