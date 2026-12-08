#!/usr/bin/env python3
"""Counts public GitHub YAML files that name an ingress class or a Gateway API class.

Used by website/src/content/guides/controller-matrix.md as a proxy for deployment in the open,
because no survey gives usage figures for Gateway API implementations. Every user who creates a
Gateway or an Ingress writes the class name in their own manifest. Read the limits in the guide
before using the numbers:

- GitHub code search totals are approximate and drift between runs.
- One repository can hold many copies of a manifest, so file totals overstate it.
- A query returns at most 1000 files, so the distinct repository count stops growing there.
- Public repositories lean towards tutorials and home labs, not towards what companies run.
  Compared with the CNCF surveys the method gets the order of ingress controllers wrong.
- A class name is chosen by the user. The names below are each project's default.

Needs the GitHub CLI (gh), logged in. Code search allows 10 requests a minute, so the run takes
about 25 minutes. The counts in the guide were read on 2026-12-07.

Usage: python3 docs/manifest-evidence.py
"""
import json
import subprocess
import time

# label, text to search for, organisations to leave out (the project's own repositories)
INGRESS = [
    ("NGINX (ingress-nginx or F5 NGINX Ingress Controller)", "ingressClassName: nginx", "kubernetes"),
    ("Traefik", "ingressClassName: traefik", "traefik"),
    ("HAProxy", "ingressClassName: haproxy", "haproxytech jcmoraisjr"),
    ("Contour", "ingressClassName: contour", "projectcontour"),
    ("Kong", "ingressClassName: kong", "Kong"),
    ("AWS Load Balancer Controller", "ingressClassName: alb", "kubernetes-sigs aws"),
    ("Istio", "ingressClassName: istio", "istio"),
    ("Cilium", "ingressClassName: cilium", "cilium"),
    ("Avi Kubernetes Operator", "ingressClassName: avi-lb", "vmware"),
]
# Only implementations that the Gateway API site lists as Conformant, see docs/conformance-evidence.py.
GATEWAY = [
    ("Istio", "gatewayClassName: istio", "istio kubernetes-sigs"),
    ("Cilium", "gatewayClassName: cilium", "cilium kubernetes-sigs"),
    ("NGINX Gateway Fabric", "gatewayClassName: nginx", "nginx nginxinc kubernetes-sigs"),
    ("Traefik", "gatewayClassName: traefik", "traefik kubernetes-sigs"),
    ("kgateway", "gatewayClassName: kgateway", "kgateway-dev kubernetes-sigs"),
    ("Kong Operator", "gatewayClassName: kong", "Kong kubernetes-sigs"),
    ("Envoy Gateway (quickstart name eg)", "gatewayClassName: eg", "envoyproxy kubernetes-sigs"),
    ("Envoy Gateway (envoy-gateway)", "gatewayClassName: envoy-gateway", "envoyproxy kubernetes-sigs"),
    ("agentgateway", "gatewayClassName: agentgateway", "agentgateway kubernetes-sigs"),
    ("GKE Gateway", "gatewayClassName: gke-l7", "GoogleCloudPlatform kubernetes-sigs"),
    ("Higress", "gatewayClassName: higress", "higress-group alibaba kubernetes-sigs"),
]


def search(query, page):
    for _ in range(6):
        p = subprocess.run(
            ["gh", "api", "-X", "GET", "search/code", "-f", f"q={query}", "-f", "per_page=100", "-f", f"page={page}"],
            capture_output=True, text=True,
        )
        if p.returncode == 0:
            return json.loads(p.stdout)
        text = (p.stderr + p.stdout).lower()
        if "only the first 1000" in text or "422" in text:
            return None
        time.sleep(35 if ("rate limit" in text or "403" in text) else 10)
    return None


def count(text, orgs):
    query = f'"{text}" language:YAML' + "".join(f" -org:{o}" for o in orgs.split())
    repos, sampled, total = set(), 0, 0
    for page in range(1, 11):
        data = search(query, page)
        time.sleep(6.5)  # stay under 10 code search requests a minute
        if data is None:
            break
        total = data["total_count"]
        items = data["items"]
        sampled += len(items)
        repos.update(i["repository"]["full_name"] for i in items)
        if len(items) < 100 or sampled >= total:
            break
    return total, len(repos), total > sampled


def table(title, rows):
    print(f"\n{title}\n{'name':<56}{'files':>9}{'repos':>8}")
    for label, text, orgs in rows:
        total, repos, capped = count(text, orgs)
        print(f"{label:<56}{total:>9}{('>=' if capped else '') + str(repos):>8}", flush=True)


if __name__ == "__main__":
    print("read on", time.strftime("%Y-%m-%d"))
    table("ingressClassName (files, and distinct repositories, at least where capped)", INGRESS)
    table("gatewayClassName", GATEWAY)
