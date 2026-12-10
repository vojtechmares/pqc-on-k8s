# Rules

The rules match the `pqc-check` CLI and the Kyverno policies of <https://www.pqc-on-k8s.dev>, so
the IDs line up across all three. `scripts/checks.jq` implements them. This file says what each one
looks at, so you can explain a finding, check by hand when the scripts cannot run, and pick the
fix. Classes: **A** config change, **B** needs a plan, **C** no config fix (see SKILL.md, step 4).

Guides are at `https://www.pqc-on-k8s.dev/guides/<slug>`.

## Contents

- [Key profiles](#key-profiles)
- [Certificate keys: PQC001 to PQC007](#certificate-keys-pqc001-to-pqc007)
- [Mesh and tunnels: PQC008, PQC010, PQC011](#mesh-and-tunnels-pqc008-pqc010-pqc011)
- [Hybrid key exchange: PQC009](#hybrid-key-exchange-pqc009)
- [The cluster itself: PQC012 to PQC014](#the-cluster-itself-pqc012-to-pqc014)
- [What no rule sees](#what-no-rule-sees)

## Key profiles

| Key | baseline | strict |
| --- | --- | --- |
| RSA 2048 or less, or cert-manager `privateKey` not set | weak | weak |
| RSA 3072, 4096, 8192 | passes | weak |
| ECDSA P-256 (the ECDSA default), P-521 | passes | weak |
| ECDSA P-384 | passes | passes |
| Ed25519 | passes | weak |

cert-manager defaults: no `algorithm` means RSA, no `size` means 2048 for RSA and 256 for ECDSA.
The same holds for the `cert-manager.io/private-key-algorithm` and `private-key-size` annotations.
Guide: `certificate-keys`.

## Certificate keys: PQC001 to PQC007

**PQC001, error.** A cert-manager `Certificate` whose `spec.privateKey`, after defaults, fails the
profile. Fix (A): set `privateKey: {algorithm: ECDSA, size: 384}`, or RSA 4096 for baseline. The
Secret keeps its old key until cert-manager issues again (B, see fixing.md).

**PQC002, error.** An Ingress, Gateway, ListenerSet or XListenerSet that cert-manager's shim acts
on, which will produce a weak key. The shim acts on an Ingress with a `cert-manager.io/issuer` or
`cert-manager.io/cluster-issuer` annotation, or `kubernetes.io/tls-acme: "true"`, and a
`spec.tls[].secretName`. It acts on a Gateway, ListenerSet or XListenerSet with an issuer
annotation and a listener with `tls.certificateRefs` (kind Secret, core group). The key comes
from the `cert-manager.io/private-key-algorithm` and `cert-manager.io/private-key-size`
annotations. Fix (A): set both annotations, for example `ECDSA` and `"384"`. Quote the size, since
annotation values are strings. The Certificate the shim creates is also reported as `PQC001`.

**PQC003, warning.** A `cert-manager.io/` annotation on a kind cert-manager does not read, so it
does nothing. The kinds are HTTPRoute, GRPCRoute, Traefik IngressRoute and IngressRouteTCP (both
API groups), Contour HTTPProxy, CiliumNetworkPolicy, CiliumClusterwideNetworkPolicy, Pomerium,
Istio Gateway, Kong TCPIngress, ApisixTls, ApisixRoute, NGINX VirtualServer, Emissary Host and
TLSContext, Citrix Listener, F5 TLSProfile, Avi HostRule and Skipper RouteGroup. Routes that
cert-manager's HTTP-01 solver creates, which are owned by a `Challenge`, are skipped. Fix (A):
create a `Certificate` with the key you want, and reference its Secret from the resource. Remove
the annotations.

**PQC004, error.** A resource references a TLS Secret, and the Secret's key fails the profile.
Either the `Certificate` that fills the Secret (matched on namespace and `spec.secretName`) is weak,
or, with secret inspection, the certificate in the Secret is. Where each kind keeps its Secret
reference:

| Kind | Field |
| --- | --- |
| Ingress, Kong TCPIngress, Skipper RouteGroup | `spec.tls[].secretName` |
| Gateway, ListenerSet, XListenerSet | `spec.listeners[].tls.certificateRefs[]` |
| Traefik IngressRoute, IngressRouteTCP | `spec.tls.secretName` |
| Traefik TLSStore | `spec.defaultCertificate.secretName` |
| Contour HTTPProxy | `spec.virtualhost.tls.secretName`, also as `namespace/name` |
| CiliumNetworkPolicy, CiliumClusterwideNetworkPolicy | `terminatingTLS.secret` in `toPorts` of `spec` and `specs[]` |
| Pomerium | `spec.certificates[]`, as `namespace/name` |
| Istio Gateway | `spec.servers[].tls.credentialName` |
| Istio DestinationRule | `trafficPolicy.tls.credentialName`, its `portLevelSettings`, and the same in `subsets[]` |
| ApisixTls | `spec.secret.{name,namespace}` |
| NGINX VirtualServer | `spec.tls.secret` |
| Emissary Host, TLSContext | `spec.tlsSecret.{name,namespace}`, `spec.secret` |
| Citrix Listener | `spec.certificates[].secret` |
| F5 TLSProfile | `spec.tls.clientSSL` and `clientSSLs[]` when `spec.tls.reference` is `secret` or `hybrid` |
| Avi HostRule | `spec.virtualhost.tls.sslKeyCertificate` with `type: secret`, and its `alternateCertificate` |
| Skupper Link, Listener, Connector, RouterAccess | `spec.tlsCredentials` |
| `cilium-config` ConfigMap | Hubble and Cluster Mesh Secrets, by fixed name, inspection only |
| Istio mesh ConfigMap | `cacerts` (`ca-cert.pem`) and `istio-ca-secret`, inspection only |

Istio Gateway and DestinationRule, Emissary TLSContext, F5, Avi, and a Cilium Secret without a
namespace do not state the Secret's namespace. For them, a unique Certificate with that Secret
name in any namespace counts, and the message says so. A reference from a resource that the
cert-manager shim owns skips the Certificate match, since PQC001 and PQC002 cover it. Fix (A or B):
fix the Certificate as for PQC001. For a Secret that cert-manager does not manage, reissue the
certificate from its CA with a stronger key. For Cilium's Hubble and Cluster Mesh certificates,
set `hubble.tls.auto.method` or `clustermesh.apiserver.tls.auto.method` to `certmanager`, with an
ECDSA P-384 issuer. For Istio's CA, plug in a CA with an ECDSA P-384 or RSA 4096 key as `cacerts`.

**PQC005, error.** With secret inspection: the referenced certificate is signed with SHA-1, MD5 or
MD2. Fix (B): reissue from an issuer that signs with SHA-256 or stronger.

**PQC006, info.** A reference that nothing in the scan resolves. Either no Certificate fills the
Secret and secret inspection is off, or the Secret does not exist, or it could not be read or
parsed. Not a weakness, but not checked either. Fix: allow inspection, or fix the reference.

**PQC007, warning.** `cert-manager.io/private-key-size` is not a number, so the shim fails. Fix (A):
a number such as `"384"`.

Guides: `certificate-keys`, `controller-matrix`, `pod-certificates`.

## Mesh and tunnels: PQC008, PQC010, PQC011

**PQC008, warning.** Traffic can skip mesh or tunnel encryption:

- Exclusion annotations on pods, and on the pod templates of Deployments, StatefulSets, DaemonSets,
  ReplicaSets, Jobs and CronJobs. Pods, ReplicaSets and Jobs that a controller owns are checked
  through the owner.
  - Istio: `traffic.sidecar.istio.io/excludeInboundPorts`, `excludeOutboundPorts`,
    `excludeOutboundIPRanges`.
  - Linkerd: `config.linkerd.io/skip-inbound-ports` and `skip-outbound-ports`, also on Namespaces.
  - Consul: `consul.hashicorp.com/transparent-proxy-exclude-inbound-ports`, `-outbound-ports` and
    `-outbound-cidrs`.
  - Kuma: `traffic.kuma.io/exclude-inbound-ports`, `exclude-outbound-ports`,
    `exclude-inbound-ips` and `exclude-outbound-ips`.
- Istio `PeerAuthentication` with `spec.mtls.mode` or a `portLevelMtls` mode of `PERMISSIVE` or
  `DISABLE`.
- Consul `ProxyDefaults` or `ServiceDefaults` with `spec.mutualTLSMode: permissive`.
- Kuma `MeshTLS` with `mode: Permissive` in `spec.rules[].default` or `spec.from[].default`.
- Submariner with `spec.cableDriver: vxlan`, which is unencrypted.

Fix (B): remove the exclusion or move to STRICT once every client sends mTLS. This can break
traffic, so it needs a plan, or the application must encrypt that traffic itself. For Submariner,
use the `libreswan` or `wireguard` cable driver. Guides: `service-mesh`,
`node-and-cluster-encryption`.

**PQC010, warning.** WireGuard between nodes or clusters: `enable-wireguard: "true"` in the
`cilium-config` ConfigMap, or `spec.wireguardEnabled` or `wireguardEnabledV6` in a Calico
`FelixConfiguration`. WireGuard uses X25519 with no pre-shared key, so recorded traffic is open to
a future quantum computer. Fix (C): no setting changes that. For traffic that must stay
confidential for years, add a hybrid key exchange on top, such as TLS 1.3 with `X25519MLKEM768` in
the application or a mesh. Guide: `node-and-cluster-encryption`.

**PQC011, error.** Workload certificates get a weak key:

- Istio's mesh configuration, the ConfigMap `istio` or `istio-<revision>`, key `mesh`. Sidecars
  generate keys from `defaultConfig.proxyMetadata`: RSA with `WORKLOAD_RSA_KEY_SIZE` bits (2048
  when unset), or ECDSA when `ECC_SIGNATURE_ALGORITHM: ECDSA`, on P-384 only with
  `ECC_CURVE: P384`.

  Fix (A, rollout B): set `ECC_SIGNATURE_ALGORITHM: ECDSA` and `ECC_CURVE: P384` under
  `meshConfig.defaultConfig.proxyMetadata`, in the Helm values or IstioOperator that render the
  ConfigMap. Workloads pick the change up on restart. A pod's `proxy.istio.io/config` annotation
  or a `ProxyConfig` can override it, and ztunnel does not use it.
- A `podCertificate` projected volume whose `keyType` fails the profile. The values are `RSA3072`,
  `RSA4096`, `ECDSAP256`, `ECDSAP384`, `ECDSAP521` and `ED25519`. Fix (A): `keyType: ECDSAP384`.

Guides: `service-mesh`, `pod-certificates`.

## Hybrid key exchange: PQC009

**PQC009, warning.** A setting that rules out `X25519MLKEM768`: a TLS version capped below 1.3, a
curve or group list without an ML-KEM hybrid, or a load balancer policy without post-quantum key
exchange. The hybrid groups are `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
In Go's numeric curve IDs they are 4588, 4587 and 4589.

| Where | Flagged when | Fix (class) |
| --- | --- | --- |
| Istio mesh config `tlsDefaults.ecdhCurves` | list without a hybrid group | put `X25519MLKEM768` first, or drop the list (Istio 1.32 offers it by default) (A) |
| Istio `Gateway` `spec.servers[].tls` | `maxProtocolVersion` TLSV1_0 to TLSV1_2, or `ecdhCurves` without a hybrid group | remove the cap, put `X25519MLKEM768` first (A) |
| Consul `Mesh` `spec.tls.incoming` and `outgoing` | max below TLSv1_3, curves without a hybrid, or no `tlsMinVersion: TLSv1_3` (unless curves name a hybrid and TLS 1.3 is allowed) | Consul 2.1 or newer: min and max `TLSv1_3`, `ecdhCurves` `X25519MLKEM768`, `X25519` or empty (A) |
| Kuma `MeshTLS` `default.tlsVersion.max` | TLS10 to TLS12 | `TLS13` or `TLSAuto` (A) |
| A container command line, such as kube-apiserver, controller manager or scheduler | `--tls-curve-preferences` without 4587, 4588 or 4589 | add 4588, or drop the flag. Go has it by default from Go 1.24, Kubernetes 1.33 (B, control plane) |
| kubelet: `kubelet-config` ConfigMap key `kubelet`, a KubeletConfiguration, k0s worker profiles, Talos | `tlsCurvePreferences` without 4587 to 4589 | add 4588, or drop the list (B, node config) |
| k0s ClusterConfig, Talos KubeAPIServerConfig and machine config | `tls-curve-preferences` in extraArgs or rawArgs | as above (B) |
| AWS ALB Ingress (class `alb`) with HTTPS | no `alb.ingress.kubernetes.io/ssl-policy`, or one without `-PQ-` | a policy with PQ in its name, such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (A) |
| AWS NLB Service with `service.beta.kubernetes.io/aws-load-balancer-ssl-cert` | no `aws-load-balancer-ssl-negotiation-policy`, or one without `-PQ-` | as above (A) |
| AWS `IngressClassParams` `spec.sslPolicy`, `LoadBalancerConfiguration` HTTPS or TLS listeners | a policy without `-PQ-` | as above (A) |
| CloudNativePG `Cluster` `spec.postgresql.parameters` | `ssl_max_protocol_version` below TLSv1.3, or `ssl_groups` (or `ssl_ecdh_curve`) unset or without a hybrid group | PostgreSQL 18 with OpenSSL 3.5 or newer: `ssl_groups: X25519MLKEM768:X25519:prime256v1` (A, restart B) |
| Strimzi `Kafka` `spec.kafka.config` | `ssl.enabled.protocols` without TLSv1.3 | add TLSv1.3. Java offers the hybrid from JDK 27 (A) |
| `RabbitmqCluster` `spec.rabbitmq.additionalConfig` | `ssl_options.versions.N` lines without `tlsv1.3` | add `ssl_options.versions.N = tlsv1.3` (A) |
| Envoy Gateway `EnvoyProxy` `spec.backendTLS`, `ClientTrafficPolicy` `spec.tls` | `maxVersion` 1.0 to 1.2, or `ecdhCurves` without a hybrid | allow 1.3, put `X25519MLKEM768` first and keep `X25519`, or drop the list (A) |
| Traefik `TLSOption`, `ServersTransport` (both API groups) | `maxVersion` VersionTLS10 to VersionTLS12, or `curvePreferences` without a hybrid | remove the cap, add `X25519MLKEM768` or drop the list (A) |

A list that only holds post-quantum groups locks out clients without them, so keep `X25519` as a
fallback. Guides: `hybrid-key-exchange`, `tls-settings`, `service-mesh`, `control-plane`,
`distributions`, `cloud-load-balancers`, `databases-and-brokers`, `backend-tls`.

## The cluster itself: PQC012 to PQC014

**PQC012, error.** A cluster key fails the profile:

- kubeadm `encryptionAlgorithm`, in the `kubeadm-config` ConfigMap key `ClusterConfiguration` or a
  ClusterConfiguration file. Unset means `RSA-2048`. The values are `RSA-2048`, `RSA-3072`,
  `RSA-4096`, `ECDSA-P256` and `ECDSA-P384`. Fix (A for new keys, B for existing ones): set
  `ECDSA-P384` (kubeadm 1.34 and later), or `RSA-4096` for baseline. Existing CAs, certificates and
  the service account key keep their keys until a planned rotation. The kubelet's self-signed
  serving certificate, `/var/lib/kubelet/pki/kubelet.crt`, stays RSA 2048 even with `ECDSA-P384`,
  since the kubelet creates it itself.
- The cluster CA in `kube-system/kube-root-ca.crt`. Fix (B or C): the installer creates it.
  Replacing it is a planned CA rotation, and on a managed cluster the provider owns it.
- The service account issuer keys from `/openid/v1/jwks`. Fix (B or C): replace
  `--service-account-signing-key-file` with an ECDSA P-384 key, and keep the old public key in
  `--service-account-key-file` during the switch. A managed cluster's provider owns this key.
- The `caBundle` of webhooks (`ValidatingWebhookConfiguration`, `MutatingWebhookConfiguration`),
  of an `APIService`, and of a CRD's conversion webhook. Fix (B): issue the serving certificate from
  an ECDSA P-384 CA. With cert-manager, make that CA a Certificate and let the cainjector fill
  `caBundle`. Components that create their own webhook certificates have their own setting.
- Talos CAs: `KubeAPIServerCAConfig`, `KubeAggregatorCAConfig`, and the machine configuration's
  `cluster.ca`, `cluster.aggregatorCA`, `cluster.etcd.ca` and `machine.ca`. Fix (B): Talos
  generates ECDSA P-256 and has no key type setting, so supply your own CA before the cluster is
  created.

Guides: `control-plane`, `distributions`.

**PQC013, warning.** Secrets are not encrypted at rest:

- kube-apiserver runs without `--encryption-provider-config`. This is visible on kubeadm, RKE2 and
  Talos, whose API server is a static Pod.
- An EncryptionConfiguration file whose first entry that covers `secrets` (by name, `*.` or `*.*`)
  starts with `identity`, or where no entry covers them.
- With the strict profile, an `aescbc` or `aesgcm` first key shorter than 32 bytes.
- k0s `spec.api` without `encryption-provider-config`, and Talos `KubeEtcdEncryptionConfig`.

Fix (B): write an EncryptionConfiguration whose first provider for secrets encrypts, preferably
`kms` (KMS v2), pass it to every API server, then rewrite existing Secrets. On k0s the API server
runs as the user `kube-apiserver`, which must be able to read the file, for example as its owner
with mode 600. This touches the
control plane and is distribution specific. Guide: `secrets-at-rest`.

**PQC014, error.** Image signatures are verified with a weak key. This covers Kyverno
`ImageValidatingPolicy` and `NamespacedImageValidatingPolicy` (`spec.attestors[].cosign.key.data`
and `notary.certs.value`), Kyverno `ClusterPolicy` and `Policy` `verifyImages` (`keys.publicKeys`
and `certificates.cert`), and Sigstore `ClusterImagePolicy` (`spec.authorities[].key.data`). Fix
(B): sign with an ECDSA key (P-384 for strict) or RSA 4096, then switch the verifying key. Images
signed with the old key stop passing. Keys in a KMS or a Secret, and keyless signing, are not
checked. Guide: `image-signing`.

## What no rule sees

Say so in the report instead of guessing:

- The TLS library inside an image: which OpenSSL, Go, Envoy or JDK a controller, database or
  broker ships, and so whether it can offer the hybrid group at all. Test the endpoint with
  `openssl s_client -groups X25519MLKEM768`.
- On K3s, a curve list in `kube-apiserver-arg` does not change what clients get. Clients connect to
  port 6443, which K3s's supervisor serves, and the flag changes only the listener behind it. Test
  the endpoint instead.
- A cloud load balancer or CDN in front of the cluster, whose TLS settings live outside it. AWS
  Load Balancer Controller resources are the exception.
- Ingress controllers other than those listed under PQC009, Redis and Valkey, Linkerd's
  certificates (Linkerd requires ECDSA P-256), Azure and Google Cloud load balancer policies, K3s
  and RKE2 configuration files, and Talos settings outside the documents listed above.
- Post-quantum signatures (ML-DSA) for certificates. cert-manager has no option for them yet.
