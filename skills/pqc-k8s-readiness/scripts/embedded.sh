#!/bin/sh
# embedded.sh - parse the YAML that some ConfigMaps hold as text, and add it to
# the object as .pqcParsed, so that checks.jq can read it:
#   kube-system/kubeadm-config  data.ClusterConfiguration
#   kube-system/kubelet-config  data.kubelet
#   istio or istio-<revision>   data.mesh
#
# Usage:  sh embedded.sh <all.json>     (rewrites the file in place)
#
# Needs jq, and yq (github.com/mikefarah/yq) or python3 with PyYAML to parse
# YAML. Without either it changes nothing, and scan.sh lists those ConfigMaps
# under "check by hand".
set -eu
f=$1

y2j() {
  if command -v yq >/dev/null 2>&1 && yq --version 2>&1 | grep -q mikefarah; then
    yq -p=yaml -o=json -I=0 '.'
  elif command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then
    python3 -c 'import sys, json, yaml; print(json.dumps(yaml.safe_load(sys.stdin), default=str))'
  else
    return 3
  fi
}

# Probe the parser once.
if ! printf 'a: 1\n' | y2j >/dev/null 2>&1; then
  echo "embedded.sh: no YAML parser (yq or python3 with PyYAML), embedded configuration not parsed" >&2
  exit 0
fi

tmp=$(mktemp)
trap 'rm -f "$tmp" "$tmp.p"' EXIT INT TERM
# index <TAB> data key, for each ConfigMap with embedded YAML
jq -r '.items | to_entries[] | .key as $i | .value
  | select(.kind == "ConfigMap" and (.apiVersion // "v1") == "v1")
  | if (.metadata.namespace == "kube-system" and .metadata.name == "kubeadm-config") then "\($i)\tClusterConfiguration"
    elif (.metadata.namespace == "kube-system" and .metadata.name == "kubelet-config") then "\($i)\tkubelet"
    elif ((.metadata.name == "istio" or (.metadata.name | startswith("istio-"))) and ((.data.mesh? // null) | type) == "string") then "\($i)\tmesh"
    else empty end' "$f" > "$tmp"

cp "$f" "$tmp.p"
while IFS="$(printf '\t')" read -r i key; do
  [ -n "$i" ] || continue
  parsed=$(jq -r --argjson i "$i" --arg k "$key" '.items[$i].data[$k] // ""' "$tmp.p" | y2j 2>/dev/null || echo null)
  [ -n "$parsed" ] || parsed=null
  jq --argjson i "$i" --arg k "$key" --argjson v "$parsed" '.items[$i].pqcParsed[$k] = $v' "$tmp.p" > "$tmp.p.new" && mv "$tmp.p.new" "$tmp.p"
done < "$tmp"
mv "$tmp.p" "$f"
