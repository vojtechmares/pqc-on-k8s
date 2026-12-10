---
title: cert-manager
topic: Certificates
covers: cert-manager Certificates, the annotations on Ingress, Gateway and ListenerSet, cainjector and the Kyverno profiles
lead: >-
  cert-manager issues RSA 2048 keys whenever nothing says otherwise, and nothing in the cluster
  tells you. Set the key everywhere cert-manager reads it, block weak keys at admission, and
  prepare for signatures that change later.
rules: [PQC001, PQC002, PQC003, PQC004, PQC005, PQC007]
guides: [certificate-keys, kyverno-policies, cli, control-plane, migration-overview, controller-matrix]
listed-on: [certificate-keys]
---

# Introduction

## The issue

The 2025 CNCF annual survey puts production use of cert-manager at 58%, so its defaults reach a lot
of clusters. If a `Certificate` has no `spec.privateKey`, cert-manager generates an
**RSA 2048** key. The same goes for an Ingress or Gateway that asks for a certificate through
annotations without `cert-manager.io/private-key-algorithm`. Per the
[API reference](https://cert-manager.io/docs/reference/api-docs/), the defaults are `RSA`, size
`2048` for RSA and `256` for ECDSA.

Annotations are a second trap. cert-manager documents them on `Ingress` and `Gateway`, not on an
`HTTPRoute` or the custom resources of ingress controllers, such as a Traefik `IngressRoute` or a
Contour `HTTPProxy`. An annotation there has no effect, which can leave you believing a key size is
set when it is not.

None of this is post-quantum. `privateKey.algorithm` accepts only `RSA`, `ECDSA` and `Ed25519`, and
public certificate authorities do not issue ML-DSA certificates yet. Better keys are hygiene and
preparation, and short lifetimes make the later switch a matter of changing one field.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Pick a profile

| Key | Baseline | Strict |
| --- | --- | --- |
| RSA 2048 or less, or nothing set | Flagged | Flagged |
| RSA 4096 or 8192 | Passes | Flagged |
| ECDSA P-256, P-521 or Ed25519 | Passes | Flagged |
| ECDSA P-384 | Passes | Passes |

The baseline profile is the minimum bar. The strict profile is opt-in and allows one key type
everywhere: check that your issuer and every client accept P-384 first, as public ACME CAs differ.

## Set the key everywhere

::: {.include src="shared/certificate-keys.md"}
:::

For the resources where annotations do nothing, create a `Certificate` and reference its Secret.
Check a Certificate with `cmctl status certificate`, then confirm the Secret holds the new key with
`pqc-check --inspect-secrets`.

## Cover ListenerSets

`ListenerSet` support is alpha in cert-manager 1.20 and needs Gateway API v1.5 or newer. Turn it on
with the Helm values `config.gatewayAPI.enableListenerSet: true` and
`config.featureGates.ListenerSets: true`, or cert-manager ignores the annotations on a
`ListenerSet`.

## Check injected CAs

cainjector fills the `caBundle` of webhooks and aggregated APIs from the Certificate or Secret named
in `cert-manager.io/inject-ca-from` or `cert-manager.io/inject-ca-from-secret`. The CA's key follows
that Certificate's `privateKey`, so the same rules apply.

## Block weak keys

Run the Kyverno policies in Audit mode first, fix what the reports show, then switch to Deny. Pick
one key profile: the strict policies replace the baseline ones. Deny rejects `CREATE` and `UPDATE`,
which includes renewals that touch a Certificate.

```sh
kubectl apply -k policy/kyverno/profiles/baseline          # Audit
kubectl get policyreport,clusterpolicyreport -A | grep -i pqc
kubectl apply -k policy/kyverno/profiles/baseline-enforce  # Deny
```

Kyverno writes a report for a resource when it is created or changed. Existing Certificates get a
report reliably only after a change, so touch them before you read the reports.

## Keep it checked

`pqc-check` finds what a single-resource policy cannot: it follows Secret references from the
controller resources back to their Certificates, and with `--inspect-secrets` reads the
certificates themselves, also from other issuers, and flags SHA-1 and MD5 signatures.

```sh
pqc-check --inspect-secrets         # read-only, the current context
helm template ./chart | pqc-check -f - --fail-on error   # in CI
```
