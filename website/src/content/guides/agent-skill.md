---
title: pqc-k8s-readiness, the agent skill
description: An agent skill that checks a cluster or its manifests for post-quantum readiness with kubectl, jq and openssl, then applies only the fixes you approve.
section: Tools
order: 18
---

## What it does

`pqc-k8s-readiness` is an [agent skill](https://agentskills.io/specification): instructions and
scripts that a coding agent loads when you ask it about the post-quantum readiness of Kubernetes.
It applies the same rules as the [`pqc-check` CLI](/guides/cli), `PQC001` to `PQC014`, with tools
you probably have already: kubectl, jq and openssl, plus the Kyverno CLI when it is installed. Then
it goes further than the CLI. It traces each finding to the file that produces it, proposes a fix,
and changes only what you approve.

It works on:

- a live cluster, read only, through your kubeconfig
- local manifests, Helm charts and Kustomize overlays, rendered the way you deploy them
- both

## Install

With the [`skills` CLI](https://github.com/vercel-labs/skills):

```sh
npx skills@latest add vojtechmares/pqc-on-k8s
```

It asks which agents to install the skill for. To choose on the command line, or to install for
your user instead of one project:

```sh
npx skills@latest add vojtechmares/pqc-on-k8s --skill pqc-k8s-readiness -a claude-code -a codex
npx skills@latest add vojtechmares/pqc-on-k8s --skill pqc-k8s-readiness -g
```

The `skills` CLI supports Claude Code, Codex, Cursor, OpenCode and, as its README puts it,
"75 more", Pi among them. It collects anonymous install data to rank skills on
[skills.sh](https://skills.sh), which is how a skill gets listed there. Set `DISABLE_TELEMETRY=1`
to turn that off. Once people install it with the CLI, the skill is listed at
`https://skills.sh/vojtechmares/pqc-on-k8s/pqc-k8s-readiness`.

To install by hand, copy the
[`skills/pqc-k8s-readiness`](https://github.com/vojtechmares/pqc-on-k8s/tree/main/skills/pqc-k8s-readiness)
directory from the repository into your agent's skills directory. That is
[`.claude/skills/`](https://code.claude.com/docs/en/skills) for Claude Code, and
[`.agents/skills/`](https://learn.chatgpt.com/docs/build-skills) for Codex. The skill follows the
open [Agent Skills format](https://agentskills.io/specification), so any agent that reads it can use
it.

It needs:

- a POSIX shell, jq and openssl (LibreSSL works too)
- kubectl, to read a cluster
- yq ([mikefarah/yq](https://github.com/mikefarah/yq)) or python3 with PyYAML, to read manifests
- helm or `kubectl kustomize`, to render charts and overlays
- optionally, the Kyverno CLI 1.20 or newer

## Use

Ask your agent, for example "check this cluster for post-quantum readiness" or "do our Helm charts
create RSA 2048 certificates?". In agents that start skills by name, such as Claude Code, you can
type `/pqc-k8s-readiness`.

It works in this order:

1. **It asks first.** Before it touches a cluster, it asks:
   - what to check: the cluster in your current kubeconfig context, local manifests, or both. It
     names the context and asks you to confirm it.
   - how changes reach your cluster: declaratively with GitOps, through Argo CD, Flux CD, Rancher
     Fleet or another tool, or imperatively with a Makefile, scripts, `helm upgrade` or
     `kubectl apply`.
   - which profile to use, baseline or strict, as in the
     [certificate key guide](/guides/certificate-keys#what-the-two-profiles-accept).
   - whether it may read the certificate in the TLS Secrets that resources reference.
   - whether to cross-check with the [Kyverno policies](/guides/kyverno-policies), when the
     Kyverno CLI is installed.
2. **It scans.** For a cluster, `collect.sh` reads it with `kubectl get` and nothing else. For
   manifests, `manifests.sh` reads the rendered output. Then `scan.sh` applies the rules and prints
   the findings the way `pqc-check` does.
3. **It reports.** Findings are grouped by theme. Each one names the file, chart value or overlay
   that produces it, a proposed fix, and a class:
   - a config change;
   - a change that needs a plan, such as reissuing certificates, rotating keys or restarting
     workloads;
   - no config fix at all.
4. **It asks which fixes to apply.** Nothing changes unless you say yes to that fix.
5. **It applies the approved fixes** where they belong: in the Git repository your GitOps tool syncs
   from, or in the files your Makefile or scripts deploy. It shows the diff and scans the rendered
   result again. Commits, pull requests and deploys are left to you, unless you ask it to do them.
6. **It verifies** after the rollout. It also offers to keep things fixed, with the Kyverno policies
   in Audit mode or a manifest scan in CI.

## What it never does

- change a cluster or a repository before you approve that change
- read a private key. It never lists Secrets or prints them. With your permission, it reads only
  the certificate of a referenced Secret, by name.
- use kubectl to change an object that Argo CD, Flux or Fleet manages, since the tool would revert
  it
- run a disruptive step. Rotating a CA or the service account key, forcing reissuance, turning on
  encryption at rest, switching policies to Deny, setting mTLS to STRICT and restarting workloads
  are written up as a plan for you.
- change anything when no one can answer its questions, as in CI. Then it only reports.

These rules are instructions to the agent, so they hold only as well as your agent follows them.
Keep your agent's permission prompts on for commands that change things.

## Same answers as the CLI

The rules are in `scripts/checks.jq`, a port of the CLI's checks to jq, and `scripts/pem-keys.sh`
reads keys from certificates with openssl. On 8 December 2026 the findings matched those of
`pqc-check`, rule for rule and resource for resource, on three inputs:

- the fixtures in `policy/tests/fixtures`, with both profiles
- extra files for kubeadm, the kubelet, encryption at rest, k0s, Talos, the service account issuer
  keys, CA bundles, image signing keys and TLS Secrets in manifests
- a kind cluster running cert-manager, with secret inspection

The message text differs in two places: the wording of a few fixes, and signature algorithm names,
which come from OpenSSL instead of Go. Without yq or PyYAML, the YAML inside kubeadm's and Istio's
ConfigMaps is not parsed, and the report lists those ConfigMaps to check by hand.

## Skill, CLI or policies

| You want | Use |
| --- | --- |
| A scan in CI, or one static binary | the [`pqc-check` CLI](/guides/cli) |
| To stop new weak keys at admission | the [Kyverno policies](/guides/kyverno-policies) |
| A coding agent that scans, traces findings to your charts and overlays, and fixes what you approve | this skill |

## Limits

- `npx skills add` installs the skill from the repository's default branch on GitHub, so it
  installs whatever version is there.
- The skill checks what the CLI checks, and has the [same limits](/guides/cli#limits). It cannot
  see the TLS library inside an image, so it suggests an
  [`openssl s_client` test](/guides/hybrid-key-exchange#verify-what-you-actually-serve) for
  endpoints.
- With the Kyverno CLI 1.20.0, `kyverno apply --cluster` evaluated no resources with these
  policies. Given as files, `Gateway` (Gateway API and Istio), Consul `Mesh` and `ProxyDefaults`,
  Pomerium and AWS `IngressClassParams` get no policy result. Without a cluster the CLI guesses
  their resource names from the kind (`gatewaies` and so on), so the Gateway key policy is not
  evaluated for Gateway files. So the skill passes the CLI resource files, and treats its results
  as a cross-check.
- Agents differ in how they ask questions, run commands and keep state. The skill asks in the chat
  when an agent has no question tool. It sets its variables again in every command, because some
  agents start a new shell for each one.
- The scripts were tested as described above, against OpenSSL 4.1, LibreSSL 3.3, yq and PyYAML. How
  each agent follows the instructions was not tested across agents.

## Related

- [`pqc-check`, the standalone CLI](/guides/cli)
- [Kyverno policies](/guides/kyverno-policies)
- [Certificate key choices with cert-manager](/guides/certificate-keys)
- [Hybrid post-quantum key exchange on your ingress](/guides/hybrid-key-exchange)
