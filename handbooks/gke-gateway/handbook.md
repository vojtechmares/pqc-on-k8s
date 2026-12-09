---
title: GKE Gateway
topic: Gateway API implementation and cloud load balancer
covers: GKE Gateway classes, Google Cloud Application Load Balancers, SSL policies, FrontendConfig and GCPGatewayPolicy
lead: >-
  Google Cloud's Application Load Balancers have offered hybrid post-quantum key exchange by default
  since October 2026. Make sure no SSL policy defers it, and remember the load balancer covers only
  the first hop.
rules: [PQC001, PQC002]
guides: [cloud-load-balancers, hybrid-key-exchange, backend-tls, certificate-keys, controller-matrix]
listed-on: [hybrid-key-exchange, cloud-load-balancers, controller-matrix]
---

# Introduction

## The issue

The GKE Gateway classes `gke-l7-global-external-managed`, `gke-l7-regional-external-managed` and
`gke-l7-rilb` [create Application Load Balancers](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gateway-api),
and Google Cloud's
[post-quantum TLS documentation](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls)
says post-quantum key exchange "has been enabled by default since October 2026" for load
balancers with no SSL policy, or with one without a post-quantum key exchange setting.

Two things can still leave traffic without it. An SSL policy can set `post-quantum-key-exchange`
to `DEFERRED`, which delays it until October 2027. And it applies to "connections between the
client and the load balancer" only: the connection from the load balancer to your backends is a
separate one.

The policies live in Google Cloud, not in the cluster. A `FrontendConfig` or a `GCPGatewayPolicy`
only names one, so the tools here cannot see its settings.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Check the SSL policies

List the SSL policies your `FrontendConfig` and `GCPGatewayPolicy` resources attach, and read each
one in Google Cloud:

```sh
kubectl get frontendconfigs,gcpgatewaypolicies -A
gcloud compute ssl-policies describe <policy>
```

Remove a `DEFERRED` setting unless a client you cannot change needs it.

## Mind the backend connection

If the path from the load balancer to your backends crosses a network you do not trust, that
second connection needs the same care. `BackendTLSPolicy` has no field for versions or curves.

## Fix the certificate keys

Google managed certificates and Google managed policies are separate from cert-manager. Where
cert-manager issues a Gateway's certificate, set the key in the annotations or the Certificate.

::: {.include src="shared/certificate-keys.md"}
:::

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::
