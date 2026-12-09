# References

Primary sources used by this repository and the website. Where a source could not be read, or does
not say what you might expect, the note says so.

## Government statements

- [Joint statement on recent advances in cryptographic and cybersecurity capabilities][cisa]
  (Office of the National Cyber Director, NSA and CISA, 2 December 2026). A short press release.
  Key points, quoted:
  - "Recently, American SI companies have disclosed discoveries that impact the security of some
    cryptography currently in use."
  - "Our current assessment, in consultation with these technology companies, is that recent SI
    advances do not present an immediate and widespread threat to that cryptography."
  - "it is incumbent upon industry and the government to work together to expeditiously upgrade our
    digital infrastructure and cybersecurity capabilities"
  - It refers to Executive Order 14412 and its aim "to accelerate the nation's transition to a
    post-quantum cryptography readiness posture".

  It contains **no technical migration checklist, no deadline, and no links to further guidance**.
  It does not name any company.
- [NSA announcement on the transition to post-quantum cryptography][nsa]. Linked from the Anthropic
  and OpenAI statement as "the steps the NSA has laid out". The NSA website refused automated
  access when this repository was written, so nothing here is derived from it. Read it directly.
- [Executive Order 14412, Securing the Nation Against Advanced Cryptographic Attacks][eo]
  (June 2026), also in the [Federal Register][eo-fr]. Deadlines in it are not restated here.

## Industry statements

- [Joint statement from Anthropic and OpenAI on recent advances in cryptography][anthropic], also
  [published by OpenAI][openai]. They say researchers at both companies found weaknesses in some
  of the cryptography that protects the internet, that the findings "do not affect NIST's
  post-quantum standards", and that both companies are moving their own migration to the first
  half of 2027. They do not say which algorithms are affected.
- [Joint statement on transition to post-quantum cryptography][nine] from Amazon, Anthropic,
  Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle.

## Standards

- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547, transition to post-quantum cryptography standards](https://csrc.nist.gov/pubs/ir/8547/final)
  (final version, published 27 October 2026)
- [RFC 10024, hybrid key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
  (August 2026, defines `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`)
- [NIST post-quantum cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography)

## cert-manager and Kyverno

- [cert-manager annotations reference](https://cert-manager.io/docs/reference/annotations/)
- [cert-manager API reference](https://cert-manager.io/docs/reference/api-docs/)
- [cert-manager: Certificate](https://cert-manager.io/docs/usage/certificate/),
  [Ingress](https://cert-manager.io/docs/usage/ingress/),
  [Gateway](https://cert-manager.io/docs/usage/gateway/)
- [cert-manager 1.20 release notes](https://cert-manager.io/docs/releases/release-notes/release-notes-1.20/)
  (ListenerSet support, alpha; the Gateway usage page lists the Helm values that turn it on)
- [Kyverno ValidatingPolicy](https://kyverno.io/docs/policy-types/validating-policy/), and
  [ClusterPolicy](https://kyverno.io/docs/policy-types/cluster-policy/), marked deprecated (since
  [Kyverno 1.19](https://github.com/kyverno/kyverno/releases/tag/v1.19.0) the legacy policy types
  show deprecation warnings)

## Ingress controllers and Gateway API

- [Traefik: TLS algorithms and post-quantum key exchange](https://doc.traefik.io/traefik/security/tls-algorithms/)
- [NGINX: post-quantum cryptography in NGINX](https://blog.nginx.org/blog/pqc-nginx)
- [Solo.io: post-quantum cryptography in Istio](https://www.solo.io/blog/post-quantum-cryptography-istio-what-works-today-how-to-enforce)
  (vendor blog, not upstream documentation)
- [Go 1.26 release notes](https://go.dev/doc/go1.26) (`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`
  on by default in `crypto/tls`)
- [Google Cloud: post-quantum TLS for load balancers](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls)
  ("enabled by default since October 2026") and [GKE: Gateway API](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gateway-api)
  (which load balancer each GatewayClass creates)
- [HAProxy: post-quantum cryptography and TLS termination](https://www.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy)
  (vendor blog; HAProxy Enterprise 3.2 and Community 3.3 builds by HAProxy, the ingress controller is
  not mentioned)
- [Contour configuration file](https://projectcontour.io/docs/main/configuration/) (`tls`
  `cipher-suites`, TLS 1.2 only) and [Kong: manage kong.conf](https://developer.konghq.com/gateway/manage-kong-conf/)
  (the `KONG_` environment variable prefix)
- [Istio Gateway reference](https://istio.io/latest/docs/reference/config/networking/gateway/)
- [Envoy Gateway API reference](https://gateway.envoyproxy.io/docs/api/extension_types/)
- [Contour: TLS termination](https://projectcontour.io/docs/main/config/tls-termination/)
- [Kong configuration reference](https://developer.konghq.com/gateway/configuration/)
- [Kong Ingress Controller: custom resources](https://developer.konghq.com/kubernetes-ingress-controller/reference/custom-resources/)
  (`TCPIngress` is marked deprecated, with `spec.tls`)
- [Gateway API: TLS](https://gateway-api.sigs.k8s.io/guides/tls/) and
  [implementations](https://gateway-api.sigs.k8s.io/docs/implementations/list/#conformant)
- [Kubernetes blog: ingress-nginx retirement](https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/)
  and the [archived repository](https://github.com/kubernetes/ingress-nginx)
- [Kubernetes: ingress-nginx statement, 2026-01-29](https://kubernetes.io/blog/2026/01/29/ingress-nginx-statement/)
  (a usage figure for ingress-nginx only: about half of cloud native environments, from internal Datadog research)
- [CNCF Annual Survey 2025 report](https://www.linuxfoundation.org/hubfs/Research%20Reports/CNCF_Annual_Survey_Report_1.15.26.pdf)
  (page 18, Figure 19: graduated projects in production, Istio 36%, Envoy 33%, cert-manager 58%;
  Cilium measured from the chart)
- [CNCF surveys repository](https://github.com/cncf/surveys/tree/e2dd7c5405be150184d8f6921340927fccac7db2/cloudnative)
  (Apache-2.0, read at commit `e2dd7c5`). The 2019, 2020 and 2021 raw answers to the ingress provider
  question are the usage data. `docs/survey-evidence.py` recomputes the shares
- [Kubernetes: list of ingress controllers](https://kubernetes.io/docs/concepts/services-networking/ingress-controllers/)
  (the candidate set for the ingress controller list)
- [Gateway API implementations page](https://gateway-api.sigs.k8s.io/docs/implementations/list/#conformant)
  (the list of Conformant implementations, the only Gateway API implementations the site references),
  the [conformance levels](https://gateway-api.sigs.k8s.io/docs/conformance/levels/) that define
  Conformant, and the [conformance reports](https://github.com/kubernetes-sigs/gateway-api/tree/main/conformance/reports)
  and [list generator](https://github.com/kubernetes-sigs/gateway-api/blob/main/tools/implist/main.go)
  the page is built from. `docs/conformance-evidence.py` recomputes the list from them
- [Gateway API `certificateRefs` type documentation, v1.7.0](https://github.com/kubernetes-sigs/gateway-api/blob/v1.7.0/apis/v1/gateway_types.go)
- [Cilium `TLSContext` and `PortRule` Go types](https://github.com/cilium/cilium/blob/main/pkg/policy/api/l4.go)
  and the [CiliumNetworkPolicy CRD](https://github.com/cilium/cilium/blob/main/pkg/k8s/apis/cilium.io/client/crds/v2/ciliumnetworkpolicies.yaml)
- [BunkerWeb Kubernetes Ingress controller](https://github.com/bunkerity/bunkerweb/blob/master/src/autoconf/controllers/IngressController.py)
  (reads `spec.tls[].secretName`)
- [Higress CRD bundle](https://github.com/higress-group/higress/blob/main/helm/core/crds/customresourcedefinitions.gen.yaml)
  (three CRDs, none with a TLS certificate field)
- [Pomerium ingress controller `Pomerium` resource types](https://github.com/pomerium/ingress-controller/blob/main/apis/ingress/v1/pomerium_types.go)
  and its [certificate controller](https://github.com/pomerium/ingress-controller/blob/main/controllers/certificate/controller.go)
- [Citrix ingress controller CRD bundle](https://github.com/citrix/citrix-k8s-ingress-controller/blob/master/crd/nsic-crds.yaml)
  (`Listener` `spec.certificates[].secret`)
- [F5 BIG-IP CIS CRDs](https://github.com/F5Networks/k8s-bigip-ctlr/blob/master/docs/config_examples/customResourceDefinitions/customresourcedefinitions.yml)
  and the [TLSProfile reference](https://clouddocs.f5.com/containers/latest/userguide/crd/tlsprofile.html)
  (`spec.tls.clientSSLs` and `spec.tls.reference`)
- [VMware Avi Kubernetes Operator `HostRule` CRD](https://github.com/vmware/load-balancer-and-ingress-services-for-kubernetes/blob/master/helm/ako/crds/ako.vmware.com_hostrules.yaml)
  and its [documentation](https://github.com/vmware/load-balancer-and-ingress-services-for-kubernetes/blob/master/docs/crds/hostrule.md)
- [Skipper `RouteGroup` CRD](https://github.com/zalando/skipper/blob/master/dataclients/kubernetes/deploy/apply/routegroups_crd.yaml)
  (`spec.tls[].secretName`)
- [HAProxy Technologies controller CRDs](https://github.com/haproxytech/kubernetes-ingress/tree/master/crs/definition),
  its [annotations](https://github.com/haproxytech/kubernetes-ingress/blob/master/documentation/annotations.md)
  (`ssl-certificate`, available on the ConfigMap) and
  [controller flags](https://github.com/haproxytech/kubernetes-ingress/blob/master/documentation/controller.md)
  (`--default-ssl-certificate`)
- [Emissary-ingress `TLSContext` Go type](https://github.com/emissary-ingress/emissary/blob/master/pkg/api/getambassador.io/v3alpha1/crd_tlscontext.go)

## Service meshes and cluster meshes

Read on 2026-12-08. Where a statement comes from source code rather than documentation, the file
and version are named.

- [Envoy 1.40.0 release notes](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0)
  (`X25519MLKEM768` added to the default curves of clients and servers) and
  `source/common/tls/context_config_impl.cc` at `v1.39.6` and `v1.40.0` (the default curve lists)
- Istio: [1.27 change notes](https://istio.io/latest/news/releases/1.27.x/announcing-1.27/change-notes/)
  (`COMPLIANCE_POLICY=pqc`), [1.32 change notes](https://istio.io/latest/news/releases/1.32.x/announcing-1.32/change-notes/)
  (`ecdhCurves` on `Gateway`), the [mesh configuration reference](https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/),
  [PeerAuthentication](https://istio.io/latest/docs/reference/config/security/peer_authentication/),
  [managing mesh certificates](https://istio.io/latest/docs/ops/configuration/traffic-management/manage-mesh-certificates/)
  and [multi-primary on different networks](https://istio.io/latest/docs/setup/install/multicluster/multi-primary_multi-network/).
  From the 1.32.1 source: `pilot/pkg/networking/core/cluster_tls.go` and `listener.go` set no
  curves for `ISTIO_MUTUAL`, `pkg/features/security.go` describes `COMPLIANCE_POLICY`, and the
  `istio/proxy` build at 1.32.0 and 1.32.1 uses Envoy 1.40.3
- Linkerd: [automatic mTLS](https://linkerd.io/2-edge/features/automatic-mtls/),
  [announcing 2.19](https://linkerd.io/2025/10/31/announcing-linkerd-2.19/) (written by Buoyant),
  [generating certificates](https://linkerd.io/2-edge/tasks/generate-certificates/),
  [proxy configuration](https://linkerd.io/2-edge/reference/proxy-configuration/) and
  [proxy metrics](https://linkerd.io/2-edge/reference/proxy-metrics/)
- [Consul: post-quantum key exchange](https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum)
  (Consul 2.1 and later) and the `consul-k8s` v2.1.1 Mesh, ProxyDefaults and ServiceDefaults types
- [Kuma 3.0.1 release](https://github.com/kumahq/kuma/releases/tag/v3.0.1) (Envoy 1.39.6) and its
  `MeshTLS` and annotation sources
- Cilium: [WireGuard](https://docs.cilium.io/en/stable/security/network/encryption-wireguard/),
  [IPsec](https://docs.cilium.io/en/stable/security/network/encryption-ipsec/),
  [Cluster Mesh setup](https://docs.cilium.io/en/stable/network/clustermesh/setup/) and
  [mutual authentication](https://docs.cilium.io/en/stable/network/servicemesh/mutual-authentication/mutual-authentication/).
  From the 1.20.5 source and chart: no WireGuard pre-shared key in the agent, the `cilium-config`
  keys, the certificate methods, and the Envoy 1.39.6 image
- [WireGuard protocol](https://www.wireguard.com/protocol/) (the optional pre-shared key "for, say,
  post-quantum resistance")
- [Calico: encrypt in-cluster pod traffic](https://docs.tigera.io/calico/latest/network-policy/encrypt-cluster-pod-traffic),
  and Felix's WireGuard code at v3.33.1 (no pre-shared key)
- Submariner: [gateway engine](https://submariner.io/getting-started/architecture/gateway-engine/)
  and [subctl](https://submariner.io/operations/deployment/subctl/), and the WireGuard cable driver
  at v0.25.0 (its pre-shared key); [Libreswan changes](https://github.com/libreswan/libreswan/blob/main/CHANGES)
  (ML-KEM-768 in IKE from 5.4); [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106)
- Skupper 2.3.0 source: the `v2alpha1` types and `internal/certs/certs.go` (RSA 2048)

## Kubernetes pod certificates

- [Projected volumes](https://kubernetes.io/docs/concepts/storage/projected-volumes/)
  (`podCertificate`, stable since Kubernetes 1.37, its key types)
- [PodCertificateRequest v1](https://kubernetes.io/docs/reference/kubernetes-api/certificates/pod-certificate-request-v1/)
  (limits, and the one well-known signer, "currently unimplemented")

## Kubernetes control plane and Secrets at rest

- [kubeadm configuration v1beta4](https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/)
  (`encryptionAlgorithm`, `ECDSA-P384` from kubeadm 1.34), and kubeadm's `certs.go` and
  `pki_helpers.go` at v1.34.0 (which keys use it, an existing `sa.key` is kept)
- [kube-apiserver flags](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/)
  (`--service-account-key-file`, `--service-account-signing-endpoint`), and the generic API server
  `serving.go` at v1.35.0 and v1.36.0 (`--tls-curve-preferences` from 1.36)
- [Kubelet configuration v1beta1](https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/)
  (`tlsCurvePreferences`, "If empty, the default Go curves will be used")
- [Kubernetes blog: post-quantum cryptography in Kubernetes](https://kubernetes.io/blog/2025/07/18/pqc-in-k8s/)
  (Go 1.24 in Kubernetes 1.33, and the version skew example)
- [Dynamic admission control](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)
  (`caBundle`)
- [cert-manager annotations](https://cert-manager.io/docs/reference/annotations/) (the cainjector
  annotations)
- [Encrypting confidential data at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
  and [KMS provider](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/) (providers,
  key sizes, KMS v1 deprecated since 1.28 and disabled by default since 1.29)
- Managed clusters: [Amazon EKS envelope encryption](https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html),
  [AKS KMS data encryption](https://learn.microsoft.com/en-us/azure/aks/use-kms-etcd-encryption) and
  [GKE application-layer secrets encryption](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/encrypting-secrets)

## Kubernetes distributions

Read on 2026-12-08 at the release tags named.

- K3s v1.37.3+k3s1: `pkg/daemons/control/deps/deps.go` and Rancher dynamiclistener's `cert`
  package (ECDSA P-256 CAs, RSA 2048 `service.key`), `pkg/cli/server/server.go` (default TLS 1.2
  cipher suites), `pkg/executor/embed/embed.go` (the API server runs in process),
  `contrib/util/generate-custom-ca-certs.sh`, the [README](https://github.com/k3s-io/k3s/blob/v1.37.3%2Bk3s1/README.md),
  and the documentation on [certificates](https://docs.k3s.io/cli/certificate),
  [configuration](https://docs.k3s.io/installation/configuration) and
  [secrets encryption](https://docs.k3s.io/security/secrets-encryption)
- RKE2 v1.37.3+rke2r1: `pkg/rke2/rke2.go` (secrets encryption always on) and
  `pkg/podtemplate/spec.go` (static Pod command), and the documentation on
  [certificates](https://docs.rke2.io/security/certificates),
  [configuration](https://docs.rke2.io/install/configuration),
  [secrets encryption](https://docs.rke2.io/security/secrets_encryption) and
  [architecture](https://docs.rke2.io/architecture) (static Pods in `agent/pod-manifests`)
- Talos Linux v1.14.7: `pkg/machinery/config/generate/secrets/ca.go` and `bundle.go` (ECDSA P-256
  CAs, RSA 4096 service account key), `internal/app/machined/pkg/controllers/k8s/control_plane_final.go`
  (TLS 1.3 minimum, flags that cannot be overridden), `kubelet_spec.go`, the encryption
  configuration template, siderolabs/crypto v0.6.5, and the documentation on
  [CA rotation](https://docs.siderolabs.com/talos/v1.14/security/ca-rotation),
  [what's new in 1.14](https://docs.siderolabs.com/talos/v1.14/getting-started/what's-new-in-talos)
  and the `KubeAPIServerConfig`, `KubeletConfig`, `KubeEtcdEncryptionConfig`,
  `KubeAPIServerCAConfig`, `KubeAggregatorCAConfig` and `KubeServiceAccountConfig` references
- k0s v1.37.3+k0s.0: `pkg/certificate/manager.go` (RSA 2048, existing files kept),
  `pkg/component/controller/apiserver.go` (TLS 1.2 minimum and cipher suites, a supervised
  process), `workerconfig/reconciler.go` and `pkg/component/worker/config/config.go` (worker
  profile ConfigMaps), `clusterconfig_types.go` (`spec.api` stripped from the cluster copy), and
  the documentation on [custom CAs](https://docs.k0sproject.io/v1.37.3+k0s.0/custom-ca/),
  [replacing the CAs](https://docs.k0sproject.io/v1.37.3+k0s.0/troubleshooting/certificate-authorities/),
  [configuration](https://docs.k0sproject.io/v1.37.3+k0s.0/configuration/) and
  [dynamic configuration](https://docs.k0sproject.io/v1.37.3+k0s.0/dynamic-configuration/)
- [Kubernetes: service accounts admin](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
  (the `kube-root-ca.crt` ConfigMap "contains a bundle of certificate authority data")

## Load balancers, databases, backends and image signing

- [Elastic Load Balancing security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)
  ("Security policies with PQ in their names offer hybrid post-quantum key exchange"), and the
  AWS Load Balancer Controller v3.7.1 annotations, `configurations.md` (`--default-ssl-policy`),
  `IngressClassParams` type and `LoadBalancerConfiguration` CRD
- [Azure Application Gateway for Containers TLS policy](https://learn.microsoft.com/en-us/azure/application-gateway/for-containers/tls-policy)
  (curves P-384 and P-256 only); GKE [Ingress configuration](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/ingress-configuration)
  and [Gateway resources](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/configure-gateway-resources)
  (`sslPolicy`)
- [PostgreSQL 18 connection settings](https://www.postgresql.org/docs/18/runtime-config-connection.html)
  (`ssl_groups` default `X25519:prime256v1`), [CloudNativePG PostgreSQL configuration](https://cloudnative-pg.io/docs/1.30/postgresql_conf/),
  and CloudNativePG `pkg/certs/certs.go` at v1.30.2 (ECDSA P-256)
- [OpenSSL release notes](https://github.com/openssl/openssl/blob/master/NEWS.md) (3.5 prefers
  hybrid groups)
- [JEP 527](https://openjdk.org/jeps/527) (hybrid key exchange in JDK 27),
  [Strimzi configuration](https://strimzi.io/docs/operators/latest/configuring.html) and the
  [RabbitMQ TLS guide](https://www.rabbitmq.com/docs/ssl)
- [Redis TLS](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/)
  (`tls-groups` from 8.12) and [Valkey TLS](https://valkey.io/topics/tls/)
- Envoy Gateway v1.10.0 `tls_types.go` and `envoyproxy_types.go` (`backendTLS`, `ecdhCurves`),
  Traefik's `ServersTransport` CRD, [NGINX proxy module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html),
  [Contour compatibility matrix](https://projectcontour.io/resources/compatibility-matrix/) and
  Kong's [`.requirements` at 3.9.5](https://github.com/Kong/kong/blob/3.9.5/.requirements)
- cosign v3.1.6 `pkg/cosign/keys.go` (ECDSA P-256), the
  [Fulcio certificate specification](https://github.com/sigstore/fulcio/blob/main/docs/certificate-specification.md),
  the [Notary signature specification](https://github.com/notaryproject/specifications/blob/main/specs/signature-specification.md),
  [Sigstore: post-quantum](https://blog.sigstore.dev/post-quantum-2025/), and the Kyverno v1.20.0
  `ImageValidatingPolicy` and `ClusterPolicy` CRDs

## Agent skills

- [Agent Skills specification](https://agentskills.io/specification): the `SKILL.md` frontmatter
  (`name` must match the directory, `description` up to 1024 characters), the `scripts/` and
  `references/` directories, and "Keep your main `SKILL.md` under 500 lines"
- [The `skills` CLI](https://github.com/vercel-labs/skills): `npx skills add`, the `--skill`, `-a`
  and `-g` flags, and `docs/creating-skills.md` on where it looks. Its "Skill Discovery" section
  lists `skills/` among the standard locations, which is why the skill is in
  `skills/pqc-k8s-readiness`. Checked with `npx skills@latest add <path> --list` on 2026-12-08: it
  finds `pqc-k8s-readiness` and nothing else. The README lists Claude Code, Codex, Cursor and OpenCode "and 75 more", and
  `src/agents/definitions.ts` includes Pi
- [skills.sh CLI documentation](https://skills.sh/docs/cli): anonymous install telemetry ranks
  skills on the leaderboard, `DISABLE_TELEMETRY=1` turns it off
- [Claude Code: skills](https://code.claude.com/docs/en/skills) (`.claude/skills/`) and
  [Codex: build skills](https://learn.chatgpt.com/docs/build-skills) (`.agents/skills`)
- [Kyverno CLI `apply`](https://kyverno.io/docs/kyverno-cli/usage/apply/). With Kyverno CLI 1.20.0
  on 2026-12-08, `kyverno apply --cluster` evaluated no resources with this repository's
  policies, and `pqc-gateway-key-annotations` was not evaluated for Gateway resources given as files

Public manifest counts come from [GitHub code search](https://docs.github.com/en/search-github/searching-on-github/searching-code),
read on 2026-12-07 and repeatable with [`manifest-evidence.py`](manifest-evidence.py).

GitHub star counts used to order the controller lists were read on 2026-12-07 and can be read again
with [`controller-evidence.sh`](controller-evidence.sh). Stars measure interest, not use.

[cisa]: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities
[nsa]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[eo]: https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/
[eo-fr]: https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks
[anthropic]: https://www.anthropic.com/news/joint-statement-cryptography
[openai]: https://openai.com/index/joint-statement-recent-advances-cryptography/
[nine]: https://www.anthropic.com/news/joint-statement-post-quantum-cryptography
