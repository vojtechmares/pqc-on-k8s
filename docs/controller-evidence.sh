#!/usr/bin/env bash
# Re-reads the GitHub star counts used in website/src/content/guides/controller-matrix.md.
# Stars measure interest, not use. Needs the GitHub CLI (gh), logged in.
#
# Usage: docs/controller-evidence.sh
set -euo pipefail

repos=(
  traefik/traefik istio/istio cilium/cilium kubernetes/ingress-nginx bunkerity/bunkerweb
  higress-group/higress pomerium/ingress-controller nginx/kubernetes-ingress emissary-ingress/emissary
  kubernetes-sigs/aws-load-balancer-controller projectcontour/contour zalando/skipper
  Kong/kubernetes-ingress-controller voyagermesh/voyager kubernetes/ingress-gce
  apache/apisix-ingress-controller haproxytech/kubernetes-ingress
  Azure/application-gateway-kubernetes-ingress
  agentgateway/agentgateway kgateway-dev/kgateway envoyproxy/gateway
  nginx/nginx-gateway-fabric Kong/kong-operator
  # the other conformant Gateway API implementations that have a repository
  airlock/microgateway bohdaq/rust-web-server gravitee-io/gravitee-kubernetes-operator
  Portus-Gateway/Portus rakunlabs/turna
)

echo "read on $(date +%F)"
for r in "${repos[@]}"; do
  gh api "repos/$r" --jq '[.full_name, (.stargazers_count|tostring), (if .archived then "archived" else "" end)] | @tsv' \
    || echo "$r	not found"
done | sort -t$'\t' -k2 -nr | column -t -s$'\t'
