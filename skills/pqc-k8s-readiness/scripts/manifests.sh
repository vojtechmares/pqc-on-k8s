#!/bin/sh
# manifests.sh - read Kubernetes manifests and configuration files and write them
# as one JSON document {"items": [...]} to <dir>/all.json, for checks.jq.
#
# Usage:  sh manifests.sh <dir> <path>...
#   A path is a YAML or JSON file, a directory (searched for .yaml, .yml and .json),
#   or - for standard input. Render Helm charts and kustomizations first:
#     helm template <release> <chart> -n <namespace> -f <values> > <dir>/rendered/<name>.yaml
#     kubectl kustomize <overlay> > <dir>/rendered/<name>.yaml
#
# Besides manifests it reads kubeadm's ClusterConfiguration, a KubeletConfiguration,
# an EncryptionConfiguration, k0s's ClusterConfig, Talos machine configuration (v1alpha1,
# or Talos 1.14 documents) and a saved copy of /openid/v1/jwks.
#
# Private material is dropped while reading, before anything is written:
#   - Secrets keep only tls.crt and ca-cert.pem, the certificates;
#   - each key of an EncryptionConfiguration becomes secretBytes, its length;
#   - Talos machine configuration keeps only the fields the checks read, never a key or token.
#
# Needs jq, and yq (github.com/mikefarah/yq) or python3 with PyYAML.
set -eu

[ $# -ge 2 ] || { echo "usage: sh manifests.sh <dir> <path>..." >&2; exit 2; }
dir=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
command -v jq >/dev/null 2>&1 || { echo "manifests.sh: jq not found" >&2; exit 2; }

if command -v yq >/dev/null 2>&1 && yq --version 2>&1 | grep -q mikefarah; then
  docs() { yq ea -p=yaml -o=json -I=0 '.' "$1"; }
elif command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then
  docs() { python3 -c 'import sys, json, yaml
for d in yaml.safe_load_all(open(sys.argv[1])):
    print(json.dumps(d, default=str))' "$1"; }
else
  echo "manifests.sh: needs yq (mikefarah) or python3 with PyYAML to read YAML" >&2
  exit 2
fi

mkdir -p "$dir"
stream="$dir/docs.jsonl"
: > "$stream"
read_one() {
  if ! docs "$1" >> "$stream" 2> "$dir/err.txt"; then
    echo "manifests.sh: could not read $1: $(cat "$dir/err.txt")" >&2
  fi
  rm -f "$dir/err.txt"
}
for p in "$@"; do
  if [ "$p" = "-" ]; then
    cat > "$dir/stdin.yaml"; read_one "$dir/stdin.yaml"; rm -f "$dir/stdin.yaml"
  elif [ -d "$p" ]; then
    find "$p" -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' \) | sort | while read -r f; do read_one "$f"; done
  elif [ -f "$p" ]; then
    read_one "$p"
  else
    echo "manifests.sh: no such file or directory: $p" >&2; exit 2
  fi
done

jq -s '
  def secret_bytes: gsub("\\s"; "") as $s | ($s | length) as $l | (($s | match("=*$").length)) as $p
    | if $l % 4 == 0 then ($l / 4 * 3 - $p) else null end;
  def redact_keys: walk(if type == "object" and has("secret") and (.secret | type) == "string"
    then {name, secretBytes: (.secret | secret_bytes)} else . end);
  def pick($paths): . as $o | reduce $paths[] as $p ({}; ($o | getpath($p)) as $v | if $v == null then . else setpath($p; $v) end);
  [ .[] | select(type == "object")
    | if (.kind // "" | endswith("List")) and ((.items? | type) == "array") then .items[] else . end
    | select(type == "object")
    | if (.kind // "") == "" then
        if ((.keys? | type) == "array") and (.keys | length > 0) and all(.keys[]; (.kty? | type) == "string") then
          {apiVersion: "pqc-on-k8s.dev/v1", kind: "ServiceAccountIssuerKeys", metadata: {name: "service-account-issuer"}, keys: .keys}
        elif .version == "v1alpha1" and (((.machine? | type) == "object") or ((.cluster? | type) == "object")) then
          {apiVersion: "pqc-on-k8s.dev/v1", kind: "TalosMachineConfig", metadata: {name: "talos-machine-config"}}
          + pick([["cluster", "apiServer", "extraArgs"], ["cluster", "controllerManager", "extraArgs"], ["cluster", "scheduler", "extraArgs"],
                  ["cluster", "ca", "crt"], ["cluster", "aggregatorCA", "crt"], ["cluster", "etcd", "ca", "crt"],
                  ["machine", "ca", "crt"], ["machine", "kubelet", "extraConfig"]])
        else empty end
      elif .kind == "Secret" then
        {apiVersion, kind, metadata: {name: .metadata.name, namespace: .metadata.namespace}, type,
         data: ((.data // {}) | with_entries(select(.key == "tls.crt" or .key == "ca-cert.pem"))),
         stringData: ((.stringData // {}) | with_entries(select(.key == "tls.crt" or .key == "ca-cert.pem")))}
      elif .kind == "EncryptionConfiguration" or .kind == "KubeEtcdEncryptionConfig" then redact_keys
      elif .kind == "KubeAPIServerCAConfig" or .kind == "KubeAggregatorCAConfig" then del(.issuingCA.key)
      else . end ]
  | {items: .}' "$stream" > "$dir/all.json"
rm -f "$stream"

sh "$here/embedded.sh" "$dir/all.json"
printf 'files\n' > "$dir/source"
echo "wrote $dir/all.json"
jq -r '.items | group_by(.kind) | map("\(length) \(.[0].kind)") | join(", ")' "$dir/all.json"
