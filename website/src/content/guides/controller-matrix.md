---
title: Ingress controllers and Gateway API implementations covered
description: Which resources the Kyverno policies and pqc-check inspect for each ingress controller and Gateway API implementation, and where each keeps its TLS Secret reference.
section: Hardening
order: 15
---

## How the list was chosen

**Gateway API implementations: only conformant ones are referenced.** This guide and the rest of
the site name an implementation of the Gateway API only if the
[Gateway API implementations page](https://gateway-api.sigs.k8s.io/docs/implementations/list/#conformant)
lists it as Conformant. Implementations that are only partially conformant, or that are not on that
page, are not referenced as Gateway API implementations. That does not make them unsupported by the
tools: anything that reads its TLS certificates from `Gateway` `certificateRefs` is covered by the
`Gateway` rows of the matrix. Ingress controllers are not affected, the rule is about the Gateway
API implementations only. See [Gateway API implementations](#gateway-api-implementations).

Two kinds of public evidence exist for the ingress controllers. Neither is complete, so the guide
uses both and says which is which:

- **Usage.** The CNCF end user surveys of 2019, 2020 and 2021 asked which ingress providers
  respondents use. They are the only published per-product usage data that was found for ingress.
  The answers are self-reported, name products and not controllers, and stop in 2021. The 2025
  annual survey gives production figures for Istio, Envoy and Cilium as projects. The Kubernetes
  project also quotes one usage figure, for ingress-nginx.
- **Public manifests.** For the conformant Gateway API implementations the guide also counts public
  GitHub files that name each implementation's class. That is a proxy for deployment in the open.
  Checked against the surveys for ingress controllers it gets the order wrong, so it supports bands
  and not a ranking.
- **Interest.** For the controllers the surveys do not cover, the Kubernetes list of ingress
  controllers is ordered by the GitHub stars of each repository, and so is the list of conformant
  Gateway API implementations. Stars measure interest, not use.

The tables and the sources are in [Evidence behind the list](#evidence-behind-the-list). If your
controller is not in them, check the first rows of the matrix: most controllers use the standard
`Ingress` or `Gateway` resources for TLS, and those are covered.

## What each tool looks at

- **Kyverno policies** inspect single resources at admission. They check key settings in
  cert-manager annotations on Ingress and Gateway, the key in a Certificate, and warn about
  cert-manager annotations on resources where cert-manager does not read them.
- **`pqc-check`** does the same, and also follows a TLS Secret reference from a controller
  resource to the Certificate that fills it, or to the Secret itself, to find weak keys that no
  annotation shows. Kyverno cannot do that in a single resource policy.

## Matrix

| Controller or API | Resource | Where the TLS Secret is referenced | Policy file | pqc-check |
| --- | --- | --- | --- | --- |
| Any controller using the Ingress API | `Ingress` | `spec.tls[].secretName` | `ingress-key-annotations` | Annotations and Secret reference |
| Any Gateway API implementation | `Gateway` | `spec.listeners[].tls.certificateRefs`, may name another namespace | `gateway-key-annotations` | Annotations and Secret reference |
| Gateway API, cert-manager 1.20 and later | `ListenerSet`, and the experimental `XListenerSet` (`gateway.networking.x-k8s.io`) | same as `Gateway` | `gateway-key-annotations` | Annotations and Secret reference |
| Any Gateway API implementation | `HTTPRoute`, `GRPCRoute` | none | `httproute-annotations-no-effect` | Warns about annotations |
| Traefik | `IngressRoute`, `IngressRouteTCP` | `spec.tls.secretName` | `controllers/traefik-annotations-no-effect` | Secret reference, warns about annotations |
| Traefik | `TLSStore` | `spec.defaultCertificate.secretName` | none | Secret reference |
| Contour | `HTTPProxy` | `spec.virtualhost.tls.secretName`, may be `namespace/name` | `controllers/contour-annotations-no-effect` | Secret reference, warns about annotations |
| Cilium | `CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy` | `terminatingTLS.secret` in `toPorts[]` of the ingress and egress rules, in `spec` and in `specs[]`. The namespace is optional. `originatingTLS` is client side and is not followed | `controllers/cilium-annotations-no-effect` | Secret reference, warns about annotations |
| Pomerium | `Pomerium` (`ingress.pomerium.io`, cluster scoped) | `spec.certificates[]`, each entry `namespace/name`. `spec.caSecrets` is a CA and is not followed | `controllers/pomerium-annotations-no-effect` | Secret reference, warns about annotations |
| Istio | `Gateway` (`networking.istio.io`) | `spec.servers[].tls.credentialName`, namespace not stated | `controllers/istio-annotations-no-effect` | Secret reference, own namespace first, then a unique name |
| Kong | `TCPIngress` (`configuration.konghq.com`), deprecated by Kong in favour of Gateway API | `spec.tls[].secretName` | `controllers/kong-annotations-no-effect` | Secret reference, warns about annotations |
| Apache APISIX | `ApisixTls` | `spec.secret.name` and `spec.secret.namespace` | `controllers/apisix-annotations-no-effect` | Secret reference, warns about annotations |
| NGINX Ingress Controller (F5) | `VirtualServer` | `spec.tls.secret` | `controllers/nginx-inc-annotations-no-effect` | Secret reference, warns about annotations |
| Emissary-ingress | `Host` | `spec.tlsSecret.name` | `controllers/emissary-annotations-no-effect` | Secret reference, warns about annotations |
| Emissary-ingress | `TLSContext` | `spec.secret`, namespace syntax not confirmed. `spec.ca_secret` is a CA and is not followed | `controllers/emissary-annotations-no-effect` | Secret reference, warns about annotations |
| Citrix ingress controller | `Listener` (`citrix.com`) | `spec.certificates[].secret.name`. `secret.namespace` defaults to the namespace of the Listener. An entry with `preconfigured` names a certificate on the ADC and has no Secret | `controllers/citrix-annotations-no-effect` | Secret reference, warns about annotations |
| F5 BIG-IP Container Ingress Services | `TLSProfile` (`cis.f5.com`) | `spec.tls.clientSSL` and `spec.tls.clientSSLs[]` when `spec.tls.reference` is `secret` or `hybrid`. A value with a slash is a BIG-IP path. The namespace is not stated. `serverSSL` and `serverSSLs` are backend certificates and are not followed | `controllers/f5-cis-annotations-no-effect` | Secret reference, own namespace first, then a unique name, warns about annotations |
| VMware Avi Kubernetes Operator | `HostRule` (`ako.vmware.com`) | `spec.virtualhost.tls.sslKeyCertificate` and its `alternateCertificate`, when `type` is `secret`. Type `ref` names an object in the Avi controller. The namespace is not stated | `controllers/avi-ako-annotations-no-effect` | Secret reference, own namespace first, then a unique name, warns about annotations |
| Skipper | `RouteGroup` (`zalando.org`) | `spec.tls[].secretName`, in the namespace of the RouteGroup | `controllers/skipper-annotations-no-effect` | Secret reference, warns about annotations |

Traefik resources exist under two API groups, `traefik.io` and the legacy `traefik.containo.us`.
Both are covered.

cert-manager's `ListenerSet` support is alpha in cert-manager 1.20 and needs Gateway API v1.5 or
newer. Its [Gateway documentation](https://cert-manager.io/docs/usage/gateway/) turns it on with
the Helm values `config.gatewayAPI.enableListenerSet: true` and
`config.featureGates.ListenerSets: true`. Without them, cert-manager ignores the annotations on a
`ListenerSet`, but the policies and `pqc-check` still report them.

Service meshes and cluster meshes are covered on their own pages:
[service mesh mTLS](/guides/service-mesh/) and
[encryption between nodes and clusters](/guides/node-and-cluster-encryption/).

## Controllers covered through the standard resources

These use `Ingress` or `Gateway` for TLS, so the first rows of the matrix apply:

| Controller | Notes |
| --- | --- |
| Kong | Uses `Ingress`, plus the deprecated `TCPIngress` listed in the matrix above. Kong Operator is a conformant Gateway API implementation. `UDPIngress` has no TLS field. `KongCertificate` is not covered, its Secret reference path was not confirmed. Kong's own settings for TLS versions and ciphers are in [TLS settings](/guides/tls-settings/). |
| HAProxy Kubernetes Ingress Controller, HAProxy Ingress | Use `Ingress` `spec.tls`. The HAProxy Technologies controller defines the CRDs `Global`, `Defaults`, `Backend`, `TCP`, `Frontend` and `ValidationRules`. Read in full, none has a field that refers to a Kubernetes Secret: `cluster_secret` is a plain string, and the `ssl_certificate` fields are HAProxy settings. Its default certificate comes from the `ssl-certificate` setting, which its documentation lists as available on the ConfigMap, or from the `--default-ssl-certificate` flag. Neither is a resource the tools scan, so neither is followed. HAProxy Ingress by jcmoraisjr has no CRD definitions in its repository. |
| Cilium | Implements `Ingress` and Gateway API, plus the network policy resources in the matrix above. Its Gateway API class configuration, `CiliumGatewayClassConfig`, has no TLS Secret field. |
| Envoy Gateway | Gateway API. TLS versions and curves are set with a `ClientTrafficPolicy`. |
| NGINX Gateway Fabric | Gateway API. |
| GKE Gateway | Gateway API. Managed certificates and Google managed policies are separate from cert-manager. |
| AWS Load Balancer Controller | Referenced as an ingress controller only. Certificates usually come from AWS Certificate Manager through an annotation, not from cert-manager, so there is nothing for these tools to check. |
| ingress-nginx | Uses `Ingress`. The project is retired and its repository is archived, so plan a migration. |
| BunkerWeb | Reads the standard `Ingress` `spec.tls[].secretName`. The repository defines no custom resources, so there is nothing more to check. |
| Pomerium | Reads `Ingress` `spec.tls[].secretName` in the Ingress's own namespace, plus the `Pomerium` resource in the matrix above. Its `spec.certificateAutoProvision` asks cert-manager for certificates through an issuer. In the controller source on its main branch, the `Certificate` it creates sets no `privateKey`, so cert-manager's default of RSA 2048 applies and the `Pomerium` resource has no setting to change it. `PQC001` flags those Certificates, and under the enforce profiles Kyverno rejects them, so the auto-provisioning fails. To choose the key, create your own `Certificate` and list its Secret in `spec.certificates`. |
| Higress | `Ingress`. Its three custom resources, `WasmPlugin`, `Http2Rpc` and `McpBridge`, have no TLS certificate field. Certificates that Higress manages itself are set in the `higress-https` ConfigMap, which is not followed. |
| agentgateway, kgateway, Airlock Microgateway, Gravitee Kubernetes Operator, Portus, Turna, Bohdaq's rust-web-server | Conformant Gateway API implementations. Their own custom resources were not checked. |

## Evidence behind the list

### Usage: the CNCF end user surveys

The CNCF publishes the raw answers of its cloud native surveys in the
[`cncf/surveys` repository](https://github.com/cncf/surveys) (Apache-2.0). The 2020 and 2021
surveys asked "What ingress provider(s) (i.e., service proxy) are you using? Please select all
that apply". The 2019 survey asked the same with the word Kubernetes added after "What". The table gives the percent of respondents who answered the question: 1,338 in 2019,
463 in 2020 and 707 in 2021. It was read at commit `e2dd7c5` (2024-09-25) and
`docs/survey-evidence.py` recomputes it.

| Option | 2019 | 2020 | 2021 |
| --- | --- | --- | --- |
| NGINX | 62.0% | 62.2% | 50.5% |
| HAProxy | 22.2% | 27.2% | 32.5% |
| Envoy | 19.3% | 36.9% | 31.0% |
| Traefik | 16.1% | 17.7% | 20.8% |
| F5 | 10.2% | 9.9% | 16.5% |
| MetalLB | not offered | 9.1% | 9.6% |
| Contour | 2.1% | 5.0% | 6.5% |
| Citrix ADC | 1.0% | 1.3% | 4.8% |
| Netflix Zuul | not offered | not offered | 4.8% |
| Avi Networks | 1.2% | 2.6% | 4.7% |

How to read it:

- The question allows several answers, so the shares add up to more than 100%. The respondents
  are people the CNCF reached, not a random sample.
- The answers name products. "NGINX" covers ingress-nginx, the F5 NGINX Ingress Controller and
  plain nginx. "Envoy" covers every Envoy based controller, such as Contour, Emissary-ingress and
  Istio. The surveys cannot split either family.
- MetalLB hands out addresses to Services and does not terminate TLS. Netflix Zuul is an
  application gateway library, not a Kubernetes controller.
- Ambassador, now Emissary-ingress, was not an option. It appears in free text: 11 answers in 2019
  and 14 in 2020. Kong appears in free text 4 and 2 times.
- The 2018 survey used different answer options and is not used. The raw 2022 data has no column
  that mentions ingress, a gateway or a proxy. A text search of the 2024 annual survey PDF finds
  the word ingress only in a project name, Emissary Ingress, so no ingress question was found
  there. The text of the 2025 annual report has no ingress question either, but it does give
  project figures, see [the 2025 annual survey](#usage-the-cncf-annual-survey-2025).
- No survey or report with usage figures for Gateway API implementations was found. The places
  searched were the `cncf/surveys` repository, the CNCF annual surveys for 2024 and 2025, and web
  searches of the Gateway API, Kubernetes and CNCF sites. The surveys end before Gateway API v1.0 (October
  2023).

### Usage: the ingress-nginx figure

The Kubernetes Steering and Security Response Committees wrote on 2026-01-29, in
[their ingress-nginx statement](https://kubernetes.io/blog/2026/01/29/ingress-nginx-statement/):
"In March 2026, Kubernetes will retire Ingress NGINX, a piece of critical infrastructure for about
half of cloud native environments." Further down: "According to internal Datadog research, about
50% of cloud native environments currently rely on this tool". That is internal research by one
vendor, not a published survey, and it covers one controller. The repository is now archived. It
fits the NGINX family at 50.5% in the 2021 survey.

### Usage: what the tools check for each surveyed option

Each option in the 2021 top 10 is either checked or has a recorded reason it is not. The share is
the 2021 figure.

| Option | Controllers behind it | What the tools check |
| --- | --- | --- |
| NGINX, 50.5% | ingress-nginx, F5 NGINX Ingress Controller, plain nginx | `Ingress`, and `VirtualServer` for the F5 NGINX Ingress Controller |
| HAProxy, 32.5% | HAProxy Technologies controller, HAProxy Ingress | `Ingress`. No CRD field names a TLS Secret, see the HAProxy row above |
| Envoy, 31.0% | Contour, Emissary-ingress, Istio, Envoy Gateway, Gloo, kgateway and others | `HTTPProxy`, `Host`, `TLSContext`, Istio `Gateway` and Gateway API `Gateway`. The own resources of Gloo and kgateway were not checked |
| Traefik, 20.8% | Traefik | `Ingress`, `Gateway`, `IngressRoute`, `IngressRouteTCP`, `TLSStore` |
| F5, 16.5% | F5 BIG-IP Container Ingress Services, F5 NGINX products | `TLSProfile` for BIG-IP, `VirtualServer` for NGINX |
| MetalLB, 9.6% | MetalLB | Nothing to check, it does not terminate TLS |
| Contour, 6.5% | Contour | `HTTPProxy` |
| Citrix ADC, 4.8% | Citrix ingress controller | `Listener` |
| Netflix Zuul, 4.8% | Not a Kubernetes controller | Not checked |
| Avi Networks, 4.7% | VMware Avi Kubernetes Operator | `HostRule` |

### Usage: the CNCF annual survey 2025

The [2025 CNCF Annual Survey report](https://www.linuxfoundation.org/hubfs/Research%20Reports/CNCF_Annual_Survey_Report_1.15.26.pdf),
published in January 2026, is the newest usage data found that names projects behind Gateway API
implementations. Question 32 asks which graduated CNCF projects an organization uses in
production or is evaluating, with 395 to 596 answers per project (page 18, Figure 19).

| Project | In production |
| --- | --- |
| cert-manager | 58%, from the text |
| Istio | 36%, from the text |
| Envoy | 33%, from the text |
| Cilium | about 29%, measured from the chart |

Cilium is in the chart and not in the text. I measured its bar against a scale set by five
percentages the text does give (CoreDNS 76%, containerd 74%, cert-manager 58%, Argo 52% and Harbor
32%). The scale reproduces those five within two pixels, and the evaluating shares the text gives
for CoreDNS (5%), containerd (7%), Prometheus (12%) and Argo (20%). It puts the end of Cilium's
production segment at 29%, an estimate good to about a point. The bars are sorted by production
share, and 29% falls where the order puts Cilium, below Harbor and above Open Policy Agent. The
chart is image object 185 in the PDF.

These are project figures. Istio is a service mesh, Envoy a proxy and Cilium a network plugin, so
they do not say how many organizations use any of them as a Gateway API implementation. The
chart shows 15 projects, and the other Gateway API implementations are not among them.

### Container image pulls are not used

Docker Hub shows lifetime pulls per image, and they do not rank controllers. Read on 2026-12-07:
`library/traefik` 3.6 billion, `nginx/nginx-ingress` 1.1 billion,
`kong/kubernetes-ingress-controller` 404 million, `envoyproxy/gateway` 81 million and
`haproxytech/kubernetes-ingress` 76 million. The Pomerium controller image,
`pomerium/ingress-controller`, shows 304 million pulls and `pomerium/pomerium` 1.6 billion. That
controller has 37 stars and no survey names it, so the counts follow automated pulls as much as
users. ingress-nginx publishes to `registry.k8s.io`, and the Contour image on Docker Hub was last
updated on 2022-06-14, so neither has a comparable number.

### Ingress controllers by interest

The surveys stop in 2021 and name products, so projects that grew since, such as Cilium, Higress
and BunkerWeb, appear only here. The candidates are the controllers on the
[Kubernetes list of ingress controllers](https://kubernetes.io/docs/concepts/services-networking/ingress-controllers/),
the two the Kubernetes project maintains itself (AWS and GCE), and ingress-nginx. They are ordered
by the stars of the repository that contains the controller, read from the GitHub API on
2026-12-07. Stars measure interest, not use. A dagger marks a repository that holds the whole
product, not just the Kubernetes controller, so the count is inflated.

| # | Controller | Stars | What the tools check |
| --- | --- | --- | --- |
| 1 | Traefik † | 66,041 | `Ingress`, `Gateway`, `IngressRoute`, `IngressRouteTCP`, `TLSStore` |
| 2 | Istio † | 38,569 | Istio `Gateway`, Gateway API, `Ingress` |
| 3 | Cilium † | 25,969 | `Ingress`, Gateway API, `CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy` |
| 4 | ingress-nginx | 19,427, archived | `Ingress`. The only controller with a usage figure, see above |
| 5 | BunkerWeb † | 11,371 | `Ingress`. It is a web application firewall and defines no custom resources |
| 6 | Higress † | 9,931 | `Ingress` and Gateway API. Its three custom resources carry no TLS certificate field |
| 7 | F5 NGINX Ingress Controller | 5,120 | `VirtualServer` |
| 8 | Emissary-ingress | 4,530 | `Host`, `TLSContext` |
| 9 | AWS Load Balancer Controller | 4,350 | `Ingress`. Certificates normally come from AWS Certificate Manager |
| 10 | Contour | 3,974 | `HTTPProxy` |

Below the cut: Skipper † (3,336), Kong Ingress Controller (2,414), Voyager (1,351), GCE ingress
(1,302), Apache APISIX Ingress Controller (1,151), HAProxy Kubernetes Ingress Controller (875) and
the Azure Application Gateway Ingress Controller (703). All of them are reached through `Ingress`.
Kong (`TCPIngress`), Apache APISIX (`ApisixTls`) and Skipper (`RouteGroup`) also have their own
resources checked, because each ships a custom resource that carries a TLS Secret reference.

The rest of the Kubernetes list has fewer stars where a repository could be counted: NetScaler
(316), Kusk (278), ngrok (274), Gloo (173), Tyk Operator (198, archived), Avi (113, archived), BFE
(91) and OCI Native Ingress (34). The Pomerium Ingress Controller has 37 stars in its own
repository, `pomerium/ingress-controller`, and its `Pomerium` resource is checked. The 5,133 stars of `pomerium/pomerium` belong to the
whole product, so it is not ranked from that number. Alibaba Cloud API Gateway Ingress, FortiADC,
F5 BIG-IP Container Ingress Services, OpenNJet (hosted on Gitee), Wallarm and EnRoute could not be
counted from a GitHub repository. NetScaler (the Citrix ingress controller), Avi and F5 BIG-IP
Container Ingress Services have their own resources checked whatever their star count, because the
surveys name them.

### Gateway API implementations

Only conformant implementations are listed here and referenced elsewhere on this site. The
[Gateway API implementations page](https://gateway-api.sigs.k8s.io/docs/implementations/list/#conformant)
lists as Conformant the implementations whose conformance report meets the
[conformance levels](https://gateway-api.sigs.k8s.io/docs/conformance/levels/): every profile in
the report passes with no skipped tests, the implementation version is publicly available, and the
report is for one of the two most recent Gateway API releases. On 2026-12-07 those were v1.7 and
v1.6. The page also lists partially conformant implementations. They are not referenced.

The page is generated from the reports in the
[`kubernetes-sigs/gateway-api`](https://github.com/kubernetes-sigs/gateway-api/tree/main/conformance/reports)
repository. I recomputed the list from the raw reports with the rules of the generator
(`tools/implist/main.go` and `conformance/apis/v1`) and got the same 15 Gateway controllers and 2
service meshes. `docs/conformance-evidence.py` does it again. The list changes with each Gateway
API release and each new report, so check the page.

Conformance says what an implementation supports, and not how widely it is used. The table orders
by the stars of each implementation's repository, read on 2026-12-07. Stars measure interest, not
use. A dagger marks a repository that holds the whole product, so the count is inflated. The last
two columns come from the newest report that makes the implementation Conformant.

| # | Implementation | Stars | Gateway API release, implementation version | Gateway profiles in the report |
| --- | --- | --- | --- | --- |
| 1 | Traefik Proxy † | 66,041 | v1.7.0, v3.8.0 | GRPC, HTTP, TCP, TLS |
| 2 | Istio † | 38,569 | v1.6.0, 1.31 | GRPC, HTTP, TCP, TLS |
| 3 | Cilium † | 25,969 | v1.6.1, v1.20.0 | GRPC, HTTP, TCP, TLS, UDP |
| 4 | Higress † | 9,931 | v1.6.0, v2.2.4 | HTTP |
| 5 | agentgateway | 6,704 | v1.7.0, v1.7.0 | GRPC, HTTP, TCP, TLS |
| 6 | kgateway | 5,766 | v1.7.0, v2.5.1 | GRPC, HTTP, TCP, TLS |
| 7 | Envoy Gateway | 3,199 | v1.6.1, v1.9.0 | GRPC, HTTP, TLS |
| 8 | NGINX Gateway Fabric | 1,208 | v1.6.3, v2.8.0 | GRPC, HTTP, TCP, TLS, UDP |
| 9 | Kong Operator | 110 | v1.7.0, v2.4.0 | GRPC, HTTP, TCP, TLS, UDP |
| 10 | Portus | 26 | v1.6.2, v0.2.12 | GRPC, HTTP, TCP, TLS, UDP |
| 11 | Airlock Microgateway | 25 | v1.7.0, 5.2.3 | HTTP |
| 12 | Gravitee Kubernetes Operator | 22 | v1.6.1, 4.12.10 | HTTP |
| 13 | Bohdaq's rust-web-server | 7 | v1.6.3, 18.8.2 | GRPC, HTTP, TCP, TLS, UDP |
| 14 | Turna | 4 | v1.6.3, v0.12.5 | GRPC, HTTP, TCP, TLS, UDP |
| none | Google Kubernetes Engine (GKE Gateway) | no repository to count | v1.6.0, 1.36.2-gke.2154000 | HTTP |

The badge beside each implementation on the Gateway API page shows its newest report, whether or not
that report is Conformant on its own. For Istio and GKE that is a v1.7.0 report that is only partial
for Gateway (Istio has partial extended results, and both GKE reports skipped two core tests), so
they are Conformant through their v1.6.0 reports, which is what the table shows. They stay
Conformant only while v1.6 is one of the two most recent releases.

Cilium (v1.6.1) and Istio (v1.7.0) are also Conformant as service meshes, which is a separate list
on the page. Mesh implementations handle traffic between services in a cluster, so they do not change
which resources the tools check.

All of these keep the listener certificate in the same place. The Gateway API type documents
`certificateRefs` as: "A single CertificateRef to a Kubernetes Secret has "Core" support", and
adds that it "can reference to standard Kubernetes resources, i.e. Secret, or
implementation-specific custom resources" (`apis/v1/gateway_types.go` at v1.7.0). The tools follow
Secret references on `Gateway`. A reference to an implementation-specific kind is skipped, so a
Gateway that uses one is not checked for weak keys.

### Public manifests as a usage proxy

No survey found gives usage figures for Gateway API implementations. As a substitute, on
2026-12-07 I counted the public GitHub YAML files that contain `gatewayClassName:` with the default
class name of each conformant implementation that has a documented one, which every user writes in
their own `Gateway`. The second column is the number of distinct repositories among the files
returned. A query returns at most 1,000 files, and a plus sign marks one that hit that limit, so
its repository count is a floor. `docs/manifest-evidence.py` runs the same queries again.

| Implementation | Class name searched | Files | Repositories |
| --- | --- | --- | --- |
| Istio | `istio` | 4,184 | 458+ |
| Envoy Gateway | `envoy-gateway` and `eg` | 2,896 and 1,468 | 170+ and 495+ |
| Cilium | `cilium` | 1,740 | 391+ |
| Traefik Proxy | `traefik` | 1,099 | 580+ |
| GKE Gateway | `gke-l7` | 1,003 | 637+ |
| NGINX Gateway Fabric | `nginx` | 963 | 604 |
| agentgateway | `agentgateway` | 872 | 241 |
| kgateway | `kgateway` | 711 | 177 |
| Kong Operator | `kong` | 206 | 150 |
| Higress | `higress` | 27 | 9 |

Airlock Microgateway, the Gravitee Kubernetes Operator, Portus, Turna and Bohdaq's rust-web-server
were not counted, because I did not find a default class name for them.

What this supports: eight conformant implementations (Istio, Envoy Gateway, Cilium, Traefik, GKE,
NGINX Gateway Fabric, agentgateway and kgateway) are in the same band, within a factor of six of
each other on files and a factor of four on repositories. Kong Operator and Higress are lower, at
206 and 27 files. The two columns disagree about the order inside the top band, so no ranking among
those eight follows. For Istio, Envoy and Cilium the 2025 CNCF survey also shows production use of
the projects, at 36%, 33% and about 29%.

Why it is not a usage ranking:

- The same method on ingress controllers, using `ingressClassName:`, gets the order wrong. It
  gives nginx 88,704 files, traefik 20,256, alb 7,728, kong 1,216, haproxy 1,016, cilium 968,
  contour 373, istio 177 and avi-lb 20. The 2021 survey has HAProxy second at 32.5% and Traefik
  fourth at 20.8%, so public manifests under-count HAProxy and over-count Traefik, which k3s ships
  by default. Public repositories lean towards tutorials and home labs.
- A class name is chosen by the user, and the names above are defaults. The `kong` class name may
  also be used with other Kong products. The search also matches class names that begin with the
  searched name. For Istio, 684 files name `istio-waypoint`, an ambient mesh waypoint class and
  not an ingress gateway, and the `istio` query may include them. Without them Istio is at about
  3,500 files, still in the top band. Other names, such as `nginx`, can match longer class names
  the same way.
- One repository can hold many copies of a manifest, and code search totals drift. The same query
  returned 571 files in one run and 1,106 in another.

### What the evidence does not show

- The surveys name products, so they cannot say whether ingress-nginx or the F5 NGINX Ingress
  Controller accounts for the NGINX share, or how the Envoy share splits between controllers.
- The newest ingress controller survey data is from 2021. The 2025 annual survey adds project
  figures for Istio, Envoy and Cilium, which are not gateway figures. Nothing found says how widely
  each Gateway API implementation is used. The Gateway API list holds only conformant
  implementations, ordered by stars, and the public manifest counts only group eight of them into
  one band.
- The ingress-nginx figure is one vendor's internal research.
- Star counts change daily. The script `docs/controller-evidence.sh` reads them again.

## Resolving references, and where it cannot

When `pqc-check` follows a Secret reference it says how the match was made:

- It looks for a `Certificate` whose `spec.secretName` matches, in the namespace the reference
  points at. A Gateway API `certificateRefs` entry may name another namespace, and it is honoured.
- Some resources do not say in which namespace their Secret lives: Istio `credentialName` (the
  namespace of the gateway workload), Emissary `TLSContext`, F5 `TLSProfile` and Avi `HostRule`.
  If no Certificate matches in the resource's own namespace, a **unique** match by name in any
  namespace is used and the message says so. Two matches are reported as unresolved.
- A reference that nothing explains is reported at `info` level as `PQC006`, never as fine and
  never as weak. With `--inspect-secrets` it reads the Secret itself.

## Related

- [Kyverno policies](/guides/kyverno-policies/)
- [`pqc-check` CLI](/guides/cli/)
