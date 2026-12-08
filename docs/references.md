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
- [NIST IR 8547, transition to post-quantum cryptography standards](https://csrc.nist.gov/pubs/ir/8547/ipd)
  (linked at its initial public draft, check for a newer version)
- [NIST post-quantum cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography)

## cert-manager and Kyverno

- [cert-manager annotations reference](https://cert-manager.io/docs/reference/annotations/)
- [cert-manager API reference](https://cert-manager.io/docs/reference/api-docs/)
- [cert-manager: Certificate](https://cert-manager.io/docs/usage/certificate/),
  [Ingress](https://cert-manager.io/docs/usage/ingress/),
  [Gateway](https://cert-manager.io/docs/usage/gateway/)
- [cert-manager 1.20 release notes](https://acme.cert-manager.io/docs/releases/release-notes/release-notes-1.20)
  (ListenerSet support, alpha)
- [Kyverno ValidatingPolicy](https://kyverno.io/docs/policy-types/validating-policy/)

## Ingress controllers and Gateway API

- [Traefik: TLS algorithms and post-quantum key exchange](https://doc.traefik.io/traefik/security/tls-algorithms/)
- [NGINX: post-quantum cryptography in NGINX](https://blog.nginx.org/blog/pqc-nginx)
- [Solo.io: post-quantum cryptography in Istio](https://www.solo.io/blog/post-quantum-cryptography-istio-what-works-today-how-to-enforce)
  (vendor blog, not upstream documentation)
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
