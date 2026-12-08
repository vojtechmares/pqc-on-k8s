---
title: Pod certificates
description: The podCertificate projected volume, stable since Kubernetes 1.37, which key types it accepts, what a signer has to provide, and how the baseline and strict profiles treat it.
section: Hardening
order: 7
---

## What it is

Kubernetes 1.37 made pod certificates stable and enabled by default. A pod asks for a certificate
with a `podCertificate` source in a projected volume. The kubelet generates the private key, sends
a `PodCertificateRequest` (`certificates.k8s.io/v1`) with the public key to the signer you name,
and writes the key and the issued chain into the pod. It refreshes both before they expire. See
[projected volumes](https://kubernetes.io/docs/concepts/storage/projected-volumes/) and the
[PodCertificateRequest reference](https://kubernetes.io/docs/reference/kubernetes-api/certificates/pod-certificate-request-v1/).

The private key stays on the node: the request carries only the public key, in a stub PKCS#10
request, and the design keeps the key in kubelet memory and the pod's in-memory volume.

## You need a signer

The feature does not issue certificates itself. The reference documents one well-known signer,
`kubernetes.io/kube-apiserver-client-pod`, and says "It is currently unimplemented." Some
controller has to watch `PodCertificateRequest` objects for your `signerName` and issue them. In
December 2026 I found no such signer in cert-manager, SPIRE or Istio, so for now this means your
own controller or a third-party one.

A signer can refuse a key type it does not support, with the reason `UnsupportedKeyType`.

## Pick the key type

`keyType` is required and has no default. The accepted values are `ED25519`, `ECDSAP256`,
`ECDSAP384`, `ECDSAP521`, `RSA3072` and `RSA4096`. RSA 2048 is not on the list, so pod
certificates never have the weak default that cert-manager has.

| Profile | Accepts |
| --- | --- |
| Baseline | Every value Kubernetes accepts, because none of them is RSA of 2048 bits or less. |
| Strict | Only `ECDSAP384`, the same rule as for every other key in the strict profile. |

There is no post-quantum key type. The API reference says of the list: "Note that this list may be
expanded in the future." As with any certificate today, the key signs the handshake and does not
protect recorded traffic. That job belongs to the key exchange, see
[why key exchange comes first](/guides/migration-overview/#why-key-exchange-comes-first).

## Example

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector:
    matchLabels: { app: web }
  template:
    metadata:
      labels: { app: web }
    spec:
      containers:
        - name: web
          image: registry.example.com/web:1.0
          volumeMounts:
            - name: identity
              mountPath: /var/run/identity
              readOnly: true
      volumes:
        - name: identity
          projected:
            sources:
              - podCertificate:
                  signerName: example.com/workload
                  keyType: ECDSAP384
                  credentialBundlePath: credentialbundle.pem
```

`maxExpirationSeconds` defaults to 86400, one day, and must be between one hour and 91 days.
Signers named `kubernetes.io/...` never issue for longer than a day. Short lifetimes are the
point: they make a later switch of key type a matter of changing one field.

## What the tools here check

[`pqc-check`](/guides/cli/) reports `PQC011` for a `podCertificate` key type the profile does not
accept, in pods and in the pod templates of Deployments, StatefulSets, DaemonSets, ReplicaSets,
Jobs and CronJobs. Pods and ReplicaSets that a controller owns are skipped, their owner is checked
instead. With the baseline profile it never fires, because Kubernetes already rejects every key
type that the baseline profile would flag.

The [Kyverno policy](/guides/kyverno-policies/) `pqc-pod-certificate-ecdsa-p384-only` does the
same in the strict profile, and is switched to Deny in `strict-enforce`. It needs Kyverno to see
pods and workloads, so check the webhook load on a large cluster before you enforce it.

## Related

- [Certificate key choices with cert-manager](/guides/certificate-keys/)
- [Service mesh mTLS](/guides/service-mesh/)
