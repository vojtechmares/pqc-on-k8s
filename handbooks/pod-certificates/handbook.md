---
title: Kubernetes pod certificates
topic: Certificates
covers: The podCertificate projected volume, PodCertificateRequest, signers and key types, Kubernetes 1.37
lead: >-
  Pod certificates never get RSA 2048, because Kubernetes does not offer it. Pick the key type on
  purpose, keep lifetimes short so it can change later, and find a signer.
rules: [PQC011]
guides: [pod-certificates, certificate-keys, service-mesh, kyverno-policies, cli]
listed-on: [pod-certificates]
---

# Introduction

## The issue

Kubernetes 1.37 made pod certificates stable and enabled by default. A pod asks for a certificate
with a `podCertificate` source in a projected volume. The kubelet generates the private key, sends a
`PodCertificateRequest` with the public key to the signer you name, and writes the key and the
issued chain into the pod, refreshing both before they expire. The private key stays on the node.

The feature does not issue certificates itself. The
[reference](https://kubernetes.io/docs/reference/kubernetes-api/certificates/pod-certificate-request-v1/)
documents one well-known signer, `kubernetes.io/kube-apiserver-client-pod`, and says "It is
currently unimplemented." In December 2026 no signer was found in cert-manager, SPIRE or Istio.

`keyType` is required and has no default. The accepted values are `ED25519`, `ECDSAP256`,
`ECDSAP384`, `ECDSAP521`, `RSA3072` and `RSA4096`, so RSA 2048 is ruled out. There is no
post-quantum key type: the reference says the list "may be expanded in the future". As with any
certificate today, the key signs the handshake and does not protect recorded traffic.

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Find a signer

Some controller has to watch `PodCertificateRequest` objects for your `signerName` and issue them.
For now that means your own controller or a third-party one. A signer can refuse a key type it does
not support, with the reason `UnsupportedKeyType`.

## Pick the key type

Every value Kubernetes accepts passes the baseline profile. The strict profile accepts only
`ECDSAP384`, the same rule as for every other key:

```yaml
volumes:
  - name: identity
    projected:
      sources:
        - podCertificate:
            signerName: example.com/workload
            keyType: ECDSAP384
            credentialBundlePath: credentialbundle.pem
```

## Keep lifetimes short

`maxExpirationSeconds` defaults to 86400, one day, and must be between one hour and 91 days.
Signers named `kubernetes.io/...` never issue for longer than a day. Short lifetimes are the point:
they make a later switch of key type a matter of changing one field.

## Keep it checked

`pqc-check` reports `PQC011` for a key type the profile does not accept, in pods and in the
templates of Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs and CronJobs. With the
baseline profile it never fires, as Kubernetes already rejects what it would flag. The Kyverno
policy `pqc-pod-certificate-ecdsa-p384-only` does the same in the strict profiles and is set to
Deny in `strict-enforce`. It has Kyverno look at every pod and workload, so check the webhook load
on a large cluster first.

```sh
pqc-check --profile strict          # read-only, the current context
kubectl apply -k policy/kyverno/profiles/strict
```
