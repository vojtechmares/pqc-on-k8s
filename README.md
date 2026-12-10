# pqc-on-k8s

Post-quantum cryptography on Kubernetes: find weak TLS certificate and cluster keys, stop new ones
from being created, move your ingress to hybrid post-quantum key exchange, and find mesh, control
plane, load balancer, database and gateway settings that leave traffic without it.

Website: <https://www.pqc-on-k8s.dev>

> **Status: first iteration.** It works and it is tested, but expect rough edges. Open issues are
> listed at the end of this file.

## Why now

In December 2026 the US Office of the National Cyber Director, the NSA and CISA published a
[joint statement on recent advances in cryptographic and cybersecurity capabilities][cisa]. It
says that American "SI companies have disclosed discoveries that impact the security of some
cryptography currently in use", that the current assessment is that these advances "do not
present an immediate and widespread threat to that cryptography", and that industry and
government should "work together to expeditiously upgrade our digital infrastructure and
cybersecurity capabilities".

[Anthropic and OpenAI followed with a joint statement][lab-statement] saying their researchers
separately found weaknesses in some of the cryptography that protects the internet, that these
findings do not affect NIST's post-quantum standards, and that both companies are bringing
their own migration forward to the first half of 2027.

Two things the sources do **not** contain, so this repository does not claim them either: the
CISA statement has no technical checklist or deadline, and neither statement says which
algorithms are affected. See [docs/references.md](docs/references.md) for every source and what
it was used for.

## What is here

| Directory | What |
| --- | --- |
| [`policy/`](policy/) | Kyverno `ValidatingPolicy` manifests (CEL) for cert-manager Certificates, for cert-manager annotations on Ingress, Gateway, HTTPRoute and controller specific resources, for pod certificates, and opt-in checks for service meshes, cluster meshes, the control plane, AWS load balancers, databases, brokers and gateways. |
| [`cli/`](cli/) | `pqc-check`, a standalone Go binary that applies the same rules to a cluster or manifest files, for clusters without Kyverno. |
| [`skills/`](skills/pqc-k8s-readiness/) | `pqc-k8s-readiness`, an agent skill for Claude Code, Codex, Cursor, Pi and other agents. It applies the same rules with kubectl, jq and openssl, asks how you deploy, and fixes only what you approve, through GitOps or your deploy scripts. |
| [`website/`](website/) | The Astro site with guides on hybrid key exchange, cipher suites, per-controller settings, service meshes, encryption between nodes and clusters, pod certificates, the control plane, Secrets at rest, cloud load balancers, databases and brokers, backend TLS and image signing keys. Hosted on Cloudflare Workers. |
| [`handbooks/`](handbooks/) | Short A4 PDF handbooks drawn from the guides, one per ingress controller, Gateway API implementation, service mesh, network plugin, distribution, cloud load balancer, database and broker, built with pandoc and WeasyPrint in a container. The website offers them for download on the guides. |

> **Gateway API implementations: only conformant ones are referenced.** The website and these
> documents name an implementation of the Gateway API only if the
> [Gateway API implementations page][gwapi-conformant] lists it as Conformant. Ingress controllers
> are not affected. Details are in the [controller guide](website/src/content/guides/controller-matrix.md).

## The rules

| Rule | Meaning |
| --- | --- |
| `PQC001` | A cert-manager `Certificate` has a weak key. A missing `spec.privateKey` is RSA 2048, which is flagged. |
| `PQC002` | An Ingress or Gateway that cert-manager acts on will create a Certificate with a weak key. |
| `PQC003` | A `cert-manager.io/` annotation on a resource where cert-manager does not read it, so it has no effect. |
| `PQC004` | A resource references a Secret whose Certificate or certificate holds a weak key. CLI only. |
| `PQC005` | A referenced certificate is signed with SHA-1, MD5 or MD2. CLI only. |
| `PQC006` | A TLS Secret reference could not be resolved. Informational. CLI only. |
| `PQC007` | A cert-manager annotation value cannot be parsed. CLI only. |
| `PQC008` | Traffic can skip mesh or tunnel encryption: permissive mTLS, a proxy exclusion annotation, or an unencrypted tunnel. |
| `PQC009` | TLS settings rule out the hybrid key exchange: in a mesh, an Istio Gateway, a Kubernetes component, an AWS load balancer, CloudNativePG, Strimzi, RabbitMQ, Envoy Gateway or Traefik. |
| `PQC010` | Encryption between nodes or clusters uses a classical key exchange only, such as WireGuard in Cilium or Calico. |
| `PQC011` | Workload certificates get a weak key: Istio's sidecar key settings or a `podCertificate` key type. |
| `PQC012` | A cluster key is weak: kubeadm's key algorithm, a service account issuer key, or a webhook or aggregated API CA. The last two CLI only. |
| `PQC013` | Secrets are not encrypted at rest. The `EncryptionConfiguration` checks are CLI only. |
| `PQC014` | Image signatures are verified with a weak key. CLI only. |

The mesh checks cover Istio, Linkerd, Consul, Kuma, Cilium, Calico, Submariner and Skupper. Their
Kyverno policies are opt-in, in `policy/kyverno/meshes/`, like the control plane, load balancer,
database and gateway policies in `platform/`, `cloud/`, `data/` and `gateways/`.

Two profiles:

- **baseline** (default): RSA keys of 2048 bits or less are weak.
- **strict**: only ECDSA with the P-384 curve is accepted.

> ECDSA P-384 and RSA 4096 are **not** post-quantum algorithms. These rules enforce better
> classical key choices. The post-quantum step available today is hybrid key exchange
> (`X25519MLKEM768`) at the ingress and in the service mesh, see the website guides.

## Quick start

```sh
# install the CLI
go install pqc-on-k8s.dev/cli/pqc-check@latest

# scan manifests without a cluster, from a checkout of this repository
pqc-check -f policy/tests/fixtures

# scan the cluster in your current kubeconfig context, read-only
pqc-check
pqc-check --inspect-secrets      # also read the certificates of referenced Secrets

# install the Kyverno policies in Audit mode (Kyverno 1.20 or newer)
kubectl apply -k policy/kyverno

# or let a coding agent run the checks and fix what you approve
npx skills@latest add vojtechmares/pqc-on-k8s
```

## Development

```sh
make test         # CLI tests and the CEL checks of the policies
make build-cli    # build bin/pqc-check from this checkout
make test-skill   # the agent skill's rules against pqc-check on the fixtures
make website      # install and build the site
make handbooks    # build the PDF handbooks in a container, see handbooks/README.md
make -C handbooks publish   # and copy them to the website for download
```

`make test-policy` runs with `-count=1` on purpose. The policy files sit outside the Go module,
so Go's test cache would not notice that they changed.

`e2e/run.sh` runs the end-to-end tests on a disposable Ubuntu host that you reach as root over SSH,
for example `e2e/run.sh -H root@<host> all`, or a single test such as `k3s`. Each test removes what
it installed, and the host reboots after each one.

## What has and has not been verified

- Verified: the Go CLI (unit tests, the shared fixtures in `policy/tests/fixtures` for both profiles, and real
  certificates generated on the fly), the CEL logic of every policy against those same fixtures,
  the kustomize profiles, the site build, its type check and its internal links.
- Verified on a disposable Ubuntu 26.04 host with Kubernetes 1.37.3 and Kyverno 1.20.0: the policies
  in a real Kyverno, where every fixture of `policy/tests/cases.yaml` is admitted or denied as
  expected for both profiles, and `kyverno test policy/tests` with the Kyverno CLI 1.20.0, where all
  18 tests pass. The `kyverno apply` results without a cluster differ for a few kinds, see the
  [Kyverno guide](website/src/content/guides/kyverno-policies.md#testing).
- The `e2e/` scripts install each piece on a disposable Ubuntu host and remove it again: the Kyverno
  policies and CLI, cert-manager, Traefik, Envoy Gateway and Gateway API, and kubeadm, K3s, RKE2 and
  k0s with their key and TLS settings. The CLI was also run against live kubeadm, K3s, RKE2 and k0s
  clusters, and its findings matched the distribution tables.
- Tested: the key exchange of Traefik 3.7.19 and Envoy Gateway 1.10.0, the curve warning of Traefik
  3.8.1, and the certificate keys that cert-manager 1.21.3 creates for Ingress and Gateway. The
  [hybrid key exchange guide](website/src/content/guides/hybrid-key-exchange.md) says which.
- **Not verified:** the mesh, cloud load balancer, database and broker checks were not run against
  those products, only their CRDs were used as stand-ins in the Kyverno tests. Talos Linux was not
  installed. The CLI's cluster code is also tested with client-go's fake dynamic client and a stub
  discovery client.
- The agent skill's scripts (`skills/pqc-k8s-readiness/scripts`) were compared with `pqc-check` on
  2026-12-08. They found the same findings, rule for rule and resource for resource, on three
  inputs: the fixtures in `policy/tests/fixtures` with both profiles; extra files for kubeadm, the
  kubelet, encryption at rest, k0s, Talos, the issuer keys, CA bundles, image signing keys and
  Secrets; and a kind cluster with cert-manager, with secret inspection. They ran with OpenSSL 4.1
  and LibreSSL 3.3, and with yq and with PyYAML. `npx skills@latest add <path> --list` found the
  skill. How each agent follows `SKILL.md` was not tested across agents.
- The Cloudflare Workers config was exercised locally with `wrangler dev` only. Nothing is
  deployed and the apex to `www` redirect is a manual dashboard step, see `website/README.md`.
- The controller lists on the website rest on two kinds of evidence. Usage: the CNCF end user
  surveys of 2019 to 2021, which ask which ingress providers respondents use (NGINX 50.5%, HAProxy
  32.5%, Envoy 31.0%, Traefik 20.8% in 2021), and one figure for ingress-nginx (about half of cloud
  native environments, internal Datadog research quoted by the Kubernetes project). The surveys
  are self-reported, name products and not controllers, and stop in 2021. The 2025 CNCF annual
  survey gives production use of Istio (36%), Envoy (33%) and Cilium (about 29%, measured from a
  chart), as projects and not as gateways. No usage data was found for Gateway API
  implementations themselves. Interest: the Kubernetes list of ingress controllers and the
  Gateway API list of conformant implementations, ordered by GitHub stars read on 2026-12-07, which
  measure interest and not use. For the conformant Gateway API implementations a count of public
  GitHub manifests that name each default class puts eight of them in one band, but the same method gets the order of ingress
  controllers wrong against the surveys, so it ranks nothing. `docs/survey-evidence.py`,
  `docs/conformance-evidence.py`, `docs/manifest-evidence.py` and `docs/controller-evidence.sh` read
  the data again.
- Support for hybrid key exchange per controller is documented on the website only where a vendor
  document says so, and marked "not confirmed" elsewhere.
- Service meshes and cluster meshes: the field names, annotations and defaults the checks use were
  read in each project's source or documentation on 2026-12-08, for Istio 1.32.1, Linkerd edge,
  Consul 2.1, Kuma 3.0.1, Cilium 1.20.5, Calico 3.33.1, Submariner 0.25.0, Skupper 2.3.0 and
  Kubernetes 1.37. That Istio 1.32 sidecars negotiate `X25519MLKEM768` by default is read from
  Istio's code and its Envoy version, not from Istio's documentation. None of the meshes was
  installed to test it.
- Control plane, load balancers, databases, gateways and image signing: the field names, flags and
  defaults were read on 2026-12-08 in Kubernetes 1.34 to 1.37 sources and documentation, AWS Load
  Balancer Controller 3.7.1, CloudNativePG 1.30.2, the PostgreSQL 18, Strimzi, RabbitMQ, Redis and
  Valkey documentation, Envoy Gateway 1.10.0, Traefik's CRDs, Kyverno 1.20.0, cosign 3.1.6 and the
  Fulcio and Notary specifications. None of them was installed to test the checks, and the CLI's
  read of `/openid/v1/jwks` was tested only against a fake client.
- Kubernetes distributions: key types, default TLS flags, encryption at rest and where each takes
  component flags and kubelet settings were read on 2026-12-08 in the source and documentation of
  K3s v1.37.3+k3s1, RKE2 v1.37.3+rke2r1, Talos Linux v1.14.7 and k0s v1.37.3+k0s.0. kubeadm,
  K3s, RKE2 and k0s were installed at those versions and their rows were tested. Talos Linux was
  not installed. Supplying your own ECDSA P-384 CAs was tested on K3s only, and not on RKE2 or k0s.

## Known gaps and next steps

- Kyverno 1.19 serves `ValidatingPolicy` as `policies.kyverno.io/v1beta1`. Not tested.
- Not installed: the meshes, AWS load balancers, databases and brokers, and Talos Linux. Not tested:
  ListenerSet, the TLS handshake from Envoy Gateway to a backend, and RKE2 and k0s with your own CAs.
- Gloo specific resources are not in the registry. The HAProxy controllers were checked, see the website guide
  on covered controllers: no CRD field names a TLS Secret, and the default certificate set by the
  `ssl-certificate` ConfigMap setting or the `--default-ssl-certificate` flag is not followed.
- Citrix: four `tls_secret` fields in the `authpolicy` and `icappolicy` CRDs are not followed.
- F5 CIS `TLSProfile`, Avi `HostRule` and Emissary `TLSContext` do not state which namespace holds
  the Secret, so the tool tries the resource's namespace and then a unique name. F5 does not publish
  the CIS controller source in its GitHub repository, so how it resolves the name was not read.
- Avi: `MultiClusterIngress` has a `spec.secretName` whose purpose was not confirmed, and it is
  not followed.
- Website: a table that is narrower than the page leaves a blank strip at the right edge of its
  frame. It is cosmetic and comes from the scrolling table CSS.
- A Gateway `certificateRefs` entry that names an implementation-specific kind instead of a Secret
  is skipped, so that listener is not checked.
- Cilium: only the `terminatingTLS` Secret of network policies is followed. A custom item name in
  `certificate` or `privateKey` is not honoured by `--inspect-secrets`, which reads `tls.crt`.
- Higress certificates that it manages itself are configured in the `higress-https` ConfigMap,
  which is not followed.
- Pomerium: `spec.certificateAutoProvision` creates cert-manager Certificates without a
  `privateKey` (read in the controller source on its main branch), so they get cert-manager's RSA
  2048 default and cannot be changed from the Pomerium resource. `PQC001` flags the Certificates, and the enforce profiles reject them, which breaks the
  auto-provisioning. Behaviour may differ in the release you run, check it.
- Of Kong's resources only `TCPIngress` is covered, and Kong deprecated it. `KongCertificate` is
  not, its Secret reference path was not confirmed.
- Post-quantum certificate signatures (ML-DSA) are not covered, cert-manager has no option for
  them yet.
- `go install pqc-on-k8s.dev/cli/pqc-check` works only once the repository is public and the
  site is deployed, because the site serves the module's import path.
- The agent skill's `checks.jq` is a third copy of the rules, next to the Go CLI and the CEL
  policies. A rule change has to be made in all three.
- `npx skills add vojtechmares/pqc-on-k8s` installs what is on the default branch, so the skill is
  installable once it is merged there. skills.sh lists a skill after people install it with the
  CLI. There is no submission step.
- Istio: the workload key settings are read from the mesh configuration only. A pod's
  `proxy.istio.io/config` annotation and `ProxyConfig` resources can override them, and a missing
  mesh wide `STRICT` `PeerAuthentication` is not reported.
- Linkerd: its certificates are not checked, because Linkerd requires ECDSA P-256, and its
  default inbound policy `all-unauthenticated` is not reported.
- Azure and Google Cloud load balancers are not checked: Azure Application Gateway for Containers
  offers only classical curves, and the GKE SSL policy that would show Google's setting lives
  outside the cluster. Redis and Valkey are not checked, because no operator resource shows their
  TLS groups.
- K3s and RKE2 configuration files have no `kind` and are not read with `-f`, and K3s and k0s run
  the API server without a Pod, so their component flags and encryption at rest are not visible in
  cluster mode. For k0s, `-f k0s.yaml` covers them.
- The JDK in Strimzi's images, the Erlang/OTP in RabbitMQ's, and the OpenSSL in PostgreSQL, NGINX
  and Redis images were not confirmed, and no check can see
  them. The key types of the CAs that Strimzi and individual webhooks create were not confirmed.
- Not flagged, because their post-quantum status is unconfirmed or not a key exchange question:
  Cilium IPsec, Cilium ztunnel encryption and Submariner's `libreswan` cable driver. Consul
  cluster peering, Kuma multi-zone and Calico Enterprise cluster mesh are not covered.

## License

[Apache License 2.0](LICENSE). See also [NOTICE](NOTICE).

[cisa]: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities
[lab-statement]: https://www.anthropic.com/news/joint-statement-cryptography
[gwapi-conformant]: https://gateway-api.sigs.k8s.io/docs/implementations/list/#conformant
