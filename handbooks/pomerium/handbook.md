---
title: Pomerium
topic: Ingress controller
covers: The Pomerium Ingress Controller with Ingress, the Pomerium resource and certificate auto-provisioning
lead: >-
  Pomerium's certificate auto-provisioning asks cert-manager for RSA 2048 keys and has no setting
  to change that. Provide the certificates yourself, test the key exchange, and keep the keys
  checked.
rules: [PQC001, PQC003, PQC004]
guides: [hybrid-key-exchange, certificate-keys, controller-matrix, kyverno-policies, cli]
listed-on: [controller-matrix]
---

# Introduction

## The issue

The Pomerium Ingress Controller reads `Ingress` `spec.tls[].secretName` in the Ingress's own
namespace, and its cluster scoped `Pomerium` resource lists more certificates in
`spec.certificates`, each entry as `namespace/name`.

`spec.certificateAutoProvision` asks cert-manager for certificates through an issuer. In the
[controller source](https://github.com/pomerium/ingress-controller/blob/main/controllers/certificate/controller.go)
on its main branch, the `Certificate` it creates sets no `privateKey`, so cert-manager's default
of RSA 2048 applies, and the `Pomerium` resource has no setting to change it. Behaviour may
differ in the release you run, so check it.

The website's guides do not cover Pomerium's key exchange, so whether it negotiates a hybrid one
is not confirmed. Test it.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Provide the certificates

To choose the key, create your own `Certificate` and list its Secret in `spec.certificates`
instead of relying on `certificateAutoProvision`:

```yaml
apiVersion: ingress.pomerium.io/v1
kind: Pomerium
metadata:
  name: global                         # the name of your Pomerium resource
spec:
  certificates:
    - pomerium/app-example-com-tls     # namespace/name
```

Do this before you enforce the key policies. `PQC001` flags the auto-provisioned Certificates,
and under the enforce profiles Kyverno rejects them, so auto-provisioning fails.

## Fix the certificate keys

::: {.include src="shared/certificate-keys.md"}
:::

`spec.caSecrets` in the `Pomerium` resource holds CAs and is not followed by the tools.

## Verify what you serve

::: {.include src="shared/verify-tls.md"}
:::

If the test shows no hybrid group and the traffic must stay confidential for years, end its TLS
at a component that documents `X25519MLKEM768`, see the other handbooks in this series.

## Keep it checked

`pqc-check` follows `Ingress` and `Pomerium` Secrets back to their Certificates, and warns about
cert-manager annotations on the `Pomerium` resource:

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -k policy/kyverno     # key policies, in Audit mode
kubectl apply -f policy/kyverno/controllers/pomerium-annotations-no-effect.yaml
kubectl apply -f policy/kyverno/controllers/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
