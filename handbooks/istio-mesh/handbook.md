---
title: the Istio service mesh
topic: Service mesh
covers: Istio in sidecar and ambient mode, PeerAuthentication, exclusion annotations, workload certificates and several clusters
lead: >-
  From Istio 1.32 sidecars negotiate a hybrid post-quantum key exchange by default, per Istio's
  source code, and ambient mode gets it on request. Close the paths that skip mesh mTLS, and give workloads better keys.
rules: [PQC004, PQC008, PQC009, PQC011]
guides: [service-mesh, hybrid-key-exchange, node-and-cluster-encryption, pod-certificates, kyverno-policies, cli]
listed-on: [service-mesh]
---

# Introduction

## The issue

A service mesh encrypts traffic between pods with mutual TLS. Whether a connection gets a hybrid
key exchange depends on the key exchange the two proxies negotiate, and on whether the traffic goes
through the proxies at all.

In **sidecar mode**, Istio 1.32 builds its proxies on Envoy 1.40.3, and
[Envoy 1.40.0](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0) added
`X25519MLKEM768` to the default curves of clients and servers. Istio sets no curves for mesh mTLS,
as its reference says ["Mesh mTLS does not respect ECDH curves"](https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/),
so Envoy's default applies. That is a reading of Istio's source at 1.32.1, not a documented
promise. Istio 1.31 is built on Envoy 1.39, whose defaults are classical. In **ambient mode**,
ztunnel uses the hybrid group with `COMPLIANCE_POLICY=pqc`, and no statement was found that it does
so by default.

Permissive mTLS and exclusion annotations let traffic pass in plaintext, where no key exchange
protects it. And sidecars create RSA workload certificates by default, while istiod without a
plugged-in CA generates a self-signed CA "using RSA 2048".

::: {.include src="shared/why-now.md"}
:::

# Remediation {.remediation}

## Run Istio 1.32 or later

In sidecar mode that gives the hybrid key exchange without a setting. Verify it on your mesh
before you rely on it.

## Require it where you can

Istio 1.27 added `COMPLIANCE_POLICY=pqc`, which enforces TLS 1.3 and `X25519MLKEM768` for mTLS
between proxies, TLS at gateways and istiod's xDS server. Set it on istiod, and on ztunnel in
ambient mode:

```sh
helm upgrade istiod istio/istiod -n istio-system --reuse-values \
  --set env.COMPLIANCE_POLICY=pqc
helm upgrade ztunnel istio/ztunnel -n istio-system --reuse-values \
  --set env.COMPLIANCE_POLICY=pqc
```

It allows no fallback, so every proxy and every TLS client of your gateways must support the
group, and its help text says "This policy is experimental."

## Close the plaintext paths

Istio treats an unset mTLS mode as `PERMISSIVE`, so add a `STRICT` policy in the root namespace,
and remove `PERMISSIVE` or `DISABLE` modes, also per port in `portLevelMtls`:

```yaml
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system      # the root namespace
spec:
  mtls:
    mode: STRICT
```

Review the pod annotations `traffic.sidecar.istio.io/excludeInboundPorts`, `excludeOutboundPorts`
and `excludeOutboundIPRanges`: that traffic does not pass the sidecar.

## Give workloads better keys

Workload keys sign the handshake, so this is hygiene, not a post-quantum fix. Set ECDSA in the
mesh configuration, with P-384 for the strict profile, and plug in your own CA in the `cacerts`
Secret instead of the self-signed RSA 2048 one:

```yaml
meshConfig:
  defaultConfig:
    proxyMetadata:
      ECC_SIGNATURE_ALGORITHM: ECDSA
      ECC_CURVE: P384
```

## Mind the other TLS

`meshConfig.tlsDefaults.ecdhCurves` sets the curves for TLS that is not mesh mTLS, and replaces
Envoy's default, so put `X25519MLKEM768` first or leave it unset. Between clusters, an east-west
gateway in `AUTO_PASSTHROUGH` mode routes by SNI without ending mTLS, so the key exchange stays the
one between the workloads' proxies. A Layer 7 load balancer in front of it ends TLS and breaks
that.

## Keep it checked

Mesh mTLS needs a workload certificate, so a plain `openssl s_client` cannot show what two proxies
negotiate. The checks report `PQC008` for permissive modes and exclusions, `PQC009` for settings
that rule out the hybrid group and `PQC011` for weak workload key settings, and read the CA in
`cacerts` and `istio-ca-secret`. They cannot see a missing mesh wide `STRICT` policy or a pod's
`proxy.istio.io/config` override, so treat a clean report as nothing obviously wrong.

```sh
pqc-check --inspect-secrets         # read-only, the current context
kubectl apply -f policy/kyverno/meshes/istio-peerauthentication-mtls.yaml
kubectl apply -f policy/kyverno/meshes/istio-exclude-ports.yaml
kubectl apply -f policy/kyverno/meshes/istio-workload-key-rsa-min-size.yaml
kubectl apply -f policy/kyverno/meshes/kyverno-rbac.yaml
```

Without the directory's `kyverno-rbac.yaml`, Audit mode writes no reports for these resources.
