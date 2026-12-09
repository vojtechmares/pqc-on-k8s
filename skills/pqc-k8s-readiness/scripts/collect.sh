#!/bin/sh
# collect.sh - read, with kubectl, every resource the PQC readiness checks look
# at, and write them as one JSON document {"items": [...]} to <dir>/all.json.
#
# Usage:  sh collect.sh <dir> [-n <namespace>] [--context <name>] [--kubeconfig <file>]
#
# Read-only: it runs only `kubectl get`. It never reads Secrets. ConfigMaps
# are read only by name or label: cilium-config, the Istio mesh configuration
# (label istio.io/rev), and kubeadm-config, kubelet-config, kube-root-ca.crt
# and the k0s worker profiles in kube-system. Pods, ReplicaSets and Jobs that
# a controller owns are dropped, their owner is checked. CustomResourceDefinitions
# are kept only when they convert with a webhook, and only their conversion
# settings. The service account issuer keys are read from /openid/v1/jwks.
#
# Kinds the cluster does not serve are skipped. Kinds that fail to list, for
# example for lack of RBAC, are written to <dir>/collect.log and the run goes on.
# Needs kubectl and jq.
set -eu

[ $# -ge 1 ] || { echo "usage: sh collect.sh <dir> [-n <namespace>] [--context <name>] [--kubeconfig <file>]" >&2; exit 2; }
dir=$1; shift
ns=""
set -- "$@"
kargs=""
while [ $# -gt 0 ]; do
  case $1 in
    -n|--namespace) ns=$2; shift 2 ;;
    --context)      kargs="$kargs --context=$2"; shift 2 ;;
    --kubeconfig)   kargs="$kargs --kubeconfig=$2"; shift 2 ;;
    *) echo "collect.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
for t in kubectl jq; do command -v "$t" >/dev/null 2>&1 || { echo "collect.sh: $t not found" >&2; exit 2; }; done

mkdir -p "$dir/raw"
log="$dir/collect.log"
: > "$log"
scope="-A"
[ -n "$ns" ] && scope="-n $ns"

# kc runs kubectl with the context and kubeconfig given on the command line.
# shellcheck disable=SC2086
kc() { kubectl $kargs "$@"; }

# get <resource> [extra kubectl args...] writes raw/<resource>.json.
get() {
  res=$1; shift
  out="$dir/raw/$res$(printf '%s' "$*" | tr -c 'A-Za-z0-9._-' '_').json"
  # shellcheck disable=SC2086
  if kc get "$res" $scope "$@" -o json > "$out" 2> "$out.err"; then
    rm -f "$out.err"
  else
    if grep -q "doesn't have a resource type" "$out.err"; then
      :  # not served by this cluster, like a CRD that is not installed
    else
      echo "could not list $res: $(tr '\n' ' ' < "$out.err")" >> "$log"
    fi
    rm -f "$out" "$out.err"
  fi
}

# --- cert-manager, Ingress, Gateway API and ingress controller resources --------------
for r in \
  certificates.cert-manager.io \
  ingresses.networking.k8s.io \
  gateways.gateway.networking.k8s.io listenersets.gateway.networking.k8s.io \
  xlistenersets.gateway.networking.x-k8s.io \
  httproutes.gateway.networking.k8s.io grpcroutes.gateway.networking.k8s.io \
  ingressroute.traefik.io ingressroutetcp.traefik.io tlsstore.traefik.io \
  serverstransport.traefik.io tlsoption.traefik.io \
  ingressroute.traefik.containo.us ingressroutetcp.traefik.containo.us tlsstore.traefik.containo.us \
  serverstransport.traefik.containo.us tlsoption.traefik.containo.us \
  httpproxy.projectcontour.io \
  ciliumnetworkpolicy.cilium.io ciliumclusterwidenetworkpolicy.cilium.io \
  pomerium.ingress.pomerium.io \
  tcpingress.configuration.konghq.com \
  apisixtls.apisix.apache.org apisixroute.apisix.apache.org \
  virtualserver.k8s.nginx.org \
  host.getambassador.io tlscontext.getambassador.io \
  listener.citrix.com \
  tlsprofile.cis.f5.com \
  hostrule.ako.vmware.com \
  routegroup.zalando.org
do get "$r"; done

# --- Service meshes and encryption between nodes and clusters -------------------------
for r in \
  gateway.networking.istio.io destinationrule.networking.istio.io peerauthentication.security.istio.io \
  mesh.consul.hashicorp.com proxydefaults.consul.hashicorp.com servicedefaults.consul.hashicorp.com \
  meshtls.kuma.io \
  felixconfiguration.crd.projectcalico.org felixconfiguration.projectcalico.org \
  submariner.submariner.io \
  link.skupper.io listener.skupper.io connector.skupper.io routeraccess.skupper.io
do get "$r"; done

# --- Workloads, namespaces and Services -------------------------------------------------
for r in deployments.apps statefulsets.apps daemonsets.apps cronjobs.batch services; do get "$r"; done
# With a namespace filter, only that Namespace itself.
if [ -n "$ns" ]; then get namespaces --field-selector="metadata.name=$ns"; else get namespaces; fi
# Pods, ReplicaSets and Jobs: keep only those without a controller, or whose controller is a
# Node (the mirror Pods of static Pods such as kube-apiserver).
for r in pods replicasets.apps jobs.batch; do
  get "$r"
  f="$dir/raw/$r.json"
  [ -f "$f" ] || continue
  jq '.items |= map(select([.metadata.ownerReferences[]? | select(.controller == true and .kind != "Node")] | length == 0))' \
    "$f" > "$f.tmp" && mv "$f.tmp" "$f"
done

# --- ConfigMaps, by name and label only -------------------------------------------------
get configmaps --field-selector=metadata.name=cilium-config
get configmaps -l istio.io/rev
get configmaps -l k0s.k0sproject.io/worker-profile
if [ -z "$ns" ] || [ "$ns" = kube-system ]; then
  for name in kubeadm-config kubelet-config kube-root-ca.crt; do
    out="$dir/raw/configmap-$name.json"
    if kc get configmap "$name" -n kube-system -o json > "$out" 2> "$out.err"; then
      rm -f "$out.err"
    else
      grep -q NotFound "$out.err" || echo "could not get configmap kube-system/$name: $(tr '\n' ' ' < "$out.err")" >> "$log"
      rm -f "$out" "$out.err"
    fi
  done
fi

# --- Control plane, webhooks, aggregated APIs and image signing -------------------------
for r in \
  validatingwebhookconfigurations.admissionregistration.k8s.io \
  mutatingwebhookconfigurations.admissionregistration.k8s.io \
  apiservices.apiregistration.k8s.io \
  clusterconfig.k0s.k0sproject.io \
  imagevalidatingpolicies.policies.kyverno.io namespacedimagevalidatingpolicies.policies.kyverno.io \
  clusterpolicies.kyverno.io policies.kyverno.io \
  clusterimagepolicy.policy.sigstore.dev
do get "$r"; done
# CRDs are large: keep only those that convert with a webhook, and only that part.
out="$dir/raw/customresourcedefinitions.json"
if kc get customresourcedefinitions.apiextensions.k8s.io -o json 2> "$out.err" \
  | jq '{items: [.items[] | select(.spec.conversion.strategy == "Webhook")
          | {apiVersion, kind, metadata: {name: .metadata.name}, spec: {conversion: .spec.conversion}}]}' > "$out"; then
  rm -f "$out.err"
else
  echo "could not list customresourcedefinitions: $(tr '\n' ' ' < "$out.err")" >> "$log"
  rm -f "$out" "$out.err"
fi
# The service account issuer keys, as a pseudo resource of kind ServiceAccountIssuerKeys.
out="$dir/raw/jwks.json"
if kc get --raw /openid/v1/jwks > "$out" 2> "$out.err" && jq -e '.keys | length > 0' "$out" >/dev/null 2>&1; then
  jq '{items: [{apiVersion: "pqc-on-k8s.dev/v1", kind: "ServiceAccountIssuerKeys",
        metadata: {name: "service-account-issuer"}, keys: .keys}]}' "$out" > "$out.tmp" && mv "$out.tmp" "$out"
  rm -f "$out.err"
else
  grep -q NotFound "$out.err" 2>/dev/null || echo "could not read /openid/v1/jwks: $(tr '\n' ' ' < "$out.err" 2>/dev/null)" >> "$log"
  rm -f "$out" "$out.err"
fi

# --- One document ------------------------------------------------------------------------
# A single object (kubectl get configmap NAME) has no items; wrap it. Lists drop nothing else.
jq -s '{items: [.[] | if has("items") then .items[] else . end]
        | unique_by([.apiVersion, .kind, .metadata.namespace, .metadata.name])}' "$dir"/raw/*.json > "$dir/all.json"

sh "$(cd "$(dirname "$0")" && pwd)/embedded.sh" "$dir/all.json"
printf 'cluster\n%s\n' "$kargs" > "$dir/source"

echo "wrote $dir/all.json"
jq -r '.items | group_by(.kind) | map("\(length) \(.[0].kind)") | join(", ")' "$dir/all.json"
if [ -s "$log" ]; then echo "notes:"; cat "$log"; fi
