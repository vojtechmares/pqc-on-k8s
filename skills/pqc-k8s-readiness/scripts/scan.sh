#!/bin/sh
# scan.sh - run the PQC readiness checks on <dir>/all.json, as written by collect.sh
# (cluster) or manifests.sh (files), and print the findings like pqc-check does.
#
# Usage:  sh scan.sh <dir> [--profile baseline|strict] [--inspect-secrets] [--min-severity info|warning|error]
#
#   --profile          baseline (default) flags RSA keys of 2048 bits or less;
#                      strict allows only ECDSA P-384
#   --inspect-secrets  cluster only: read the certificate of each TLS Secret that a
#                      resource references, by name, with `kubectl get secret`. Only the
#                      tls.crt (or ca-cert.pem) value is read, never the private key, and
#                      Secrets are never listed. Needs get on secrets. With manifests, the
#                      Secrets among them are used without this flag.
#   --min-severity     lowest severity printed, default warning (all are in findings.json)
#
# Writes <dir>/findings.json. Exit code 0 always, unless the scan itself fails.
# Needs jq and openssl, and kubectl for --inspect-secrets.
# shellcheck disable=SC2016 # the $ in single quotes are jq variables
set -eu

[ $# -ge 1 ] || { echo "usage: sh scan.sh <dir> [--profile baseline|strict] [--inspect-secrets] [--min-severity info|warning|error]" >&2; exit 2; }
dir=$1; shift
profile=baseline; inspect=false; min=warning
while [ $# -gt 0 ]; do
  case $1 in
    --profile) profile=$2; shift 2 ;;
    --inspect-secrets) inspect=true; shift ;;
    --min-severity) min=$2; shift 2 ;;
    *) echo "scan.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
case $profile in baseline|strict) ;; *) echo "scan.sh: unknown profile $profile" >&2; exit 2 ;; esac
case $min in info|warning|error) ;; *) echo "scan.sh: unknown severity $min" >&2; exit 2 ;; esac
here=$(cd "$(dirname "$0")" && pwd)
all="$dir/all.json"
[ -f "$all" ] || { echo "scan.sh: $all not found, run collect.sh or manifests.sh first" >&2; exit 2; }
for t in jq openssl; do command -v "$t" >/dev/null 2>&1 || { echo "scan.sh: $t not found" >&2; exit 2; }; done

source=$(sed -n 1p "$dir/source" 2>/dev/null || echo files)
kargs=$(sed -n 2p "$dir/source" 2>/dev/null || true)
# With manifests, Secrets given in the files are used, like pqc-check does.
if [ "$source" = files ]; then
  if jq -e 'any(.items[]; .kind == "Secret")' "$all" >/dev/null; then inspect=true; else inspect=false; fi
fi

jqc() { jq -L "$here" --arg profile "$profile" --arg inspect "$inspect" "$@"; }
out="$dir/findings.jsonl"
work="$dir/work"
rm -rf "$work"; mkdir -p "$work"
: > "$out"

# 1. Everything jq decides on its own.
jqc -c 'include "checks"; findings' "$all" >> "$out"

# 2. Keys in PEM data: CA bundles, the cluster CA, image signing keys, Talos CAs.
#    The same PEM text in one object is checked once.
jqc -c 'include "checks"; reduce pem_items as $p ({seen: {}, out: []};
    ([$p.kind, $p.namespace, $p.name, $p.pem] | tojson) as $k
    | if .seen[$k] then . else .seen[$k] = true | .out += [$p] end) | .out[]' "$all" > "$work/pem.jsonl"
n=0
while IFS= read -r item; do
  n=$((n + 1))
  printf '%s' "$item" | jq -r '.pem' > "$work/pem.$n"
  if printf '%s' "$item" | jq -e '.base64' >/dev/null && ! grep -q -- '-----BEGIN' "$work/pem.$n"; then
    tr -d ' \n\r\t' < "$work/pem.$n" | openssl base64 -d -A > "$work/pem.$n.dec" 2>/dev/null || : > "$work/pem.$n.dec"
    mv "$work/pem.$n.dec" "$work/pem.$n"
  fi
  sh "$here/pem-keys.sh" < "$work/pem.$n" 2>/dev/null \
  | jqc -R -c --argjson item "$item" 'include "checks";
      pem_line | select(.key.unknown | not) | . as $l | (.key | key_verdict) as $v | select($v)
      | {rule: $item.rule, severity: "error", apiVersion: $item.apiVersion, kind: $item.kind, namespace: $item.namespace, name: $item.name,
         message: "\($item.where): \($item.what), \(if $l.type == "CERT" then "certificate " + ($l.subject // "") else "public key" end): \($v)",
         fix: $item.fix}' >> "$out" || true
done < "$work/pem.jsonl"

# 3. TLS Secrets that resources reference.
if [ "$inspect" = true ]; then
  jqc -c 'include "checks"; secret_refs' "$all" > "$work/refs.jsonl"
  # get_cert <namespace> <name> <keys...> writes the certificate PEM to stdout. Exit 1: no such
  # Secret. Exit 2: other error, message on stderr.
  get_cert() {
    gns=$1; gname=$2; shift 2
    if [ "$source" = files ]; then
      jq -r --arg ns "$gns" --arg name "$gname" '
        [.items[] | select(.kind == "Secret" and (.metadata.namespace // "") == $ns and .metadata.name == $name)] | first
        | if . == null then "MISSING" else . as $s
          | first($ARGS.positional[] as $k
              | if (($s.stringData // {})[$k] // "") != "" then "PEM\t" + ($s.stringData[$k] | @base64)
                elif (($s.data // {})[$k] // "") != "" then "PEM\t" + $s.data[$k] else empty end)
            // "NOKEY" end' "$all" --args "$@" > "$work/get"
      case $(cut -f1 "$work/get") in
        MISSING) return 1 ;;
        NOKEY) echo "secret has no $(echo "$@" | sed 's/ / or /g')" >&2; return 2 ;;
        *) cut -f2 "$work/get" | openssl base64 -d -A ;;
      esac
    else
      for k in "$@"; do
        esc=$(printf '%s' "$k" | sed 's/\./\\./g')
        # shellcheck disable=SC2086
        if ! kubectl $kargs get secret "$gname" -n "$gns" -o "jsonpath={.data.$esc}" > "$work/get" 2> "$work/get.err"; then
          if grep -q NotFound "$work/get.err"; then return 1; fi
          tr '\n' ' ' < "$work/get.err" >&2; return 2
        fi
        if [ -s "$work/get" ]; then openssl base64 -d -A < "$work/get"; return 0; fi
      done
      echo "secret has no $(echo "$@" | sed 's/ / or /g')" >&2; return 2
    fi
  }
  while IFS= read -r r; do
    ns=$(printf '%s' "$r" | jq -r '.ref.ns'); name=$(printf '%s' "$r" | jq -r '.ref.name')
    # shellcheck disable=SC2046
    set -- $(printf '%s' "$r" | jq -r '(.ref.keys // ["tls.crt"]) | join(" ")')
    status=0
    get_cert "$ns" "$name" "$@" > "$work/cert.pem" 2> "$work/cert.err" || status=$?
    if [ "$status" -eq 0 ]; then
      line=$(sh "$here/pem-keys.sh" < "$work/cert.pem" 2>/dev/null | grep '^CERT' | head -n 1 || true)
      printf '%s' "$r" | jqc -c --arg line "$line" 'include "checks";
        . as $r | "\($r.ref.ns)/\($r.ref.name)" as $key | ($r.ref | intro) as $intro
        | {apiVersion, kind, namespace, name} as $id
        | if $line == "" then $id + {rule: "PQC006", severity: "info", message: "\($intro) Secret \($key), whose certificate could not be parsed", fix: ""}
          else ($line | pem_line) as $l
            | (($l.key | key_verdict) as $v | select($v)
                | $id + {rule: "PQC004", severity: "error", message: "\($intro) Secret \($key) whose certificate (subject \($l.subject // "" | tojson)) has a weak key: \($v)", fix: $r.fix}),
              (select($l.weak_sig) | $id + {rule: "PQC005", severity: "error",
                message: "\($intro) Secret \($key) whose certificate (subject \($l.subject // "" | tojson)) is signed with \($l.sig)",
                fix: "reissue the certificate from an issuer that signs with SHA-256 or stronger"})
          end' >> "$out"
    elif [ "$status" -eq 1 ]; then
      printf '%s' "$r" | jqc -c 'include "checks";
        select((.resolved or .shim or (.ref.wellknown // false)) | not)
        | {apiVersion, kind, namespace, name, rule: "PQC006", severity: "info",
           message: "\(.ref.path) references Secret \(.ref.ns)/\(.ref.name), which is not managed by a Certificate in the scanned resources and does not exist",
           fix: "create the Secret, or correct the reference"}' >> "$out"
    else
      printf '%s' "$r" | jqc -c --arg err "$(cat "$work/cert.err")" 'include "checks";
        select(.resolved | not)
        | {apiVersion, kind, namespace, name, rule: "PQC006", severity: "info",
           message: "\(.ref | intro) Secret \(.ref.ns)/\(.ref.name), which could not be read: \($err)", fix: ""}' >> "$out"
    fi
  done < "$work/refs.jsonl"
fi
rm -rf "$work"

# 4. The report.
jq -s -L "$here" 'include "checks"; sorted' "$out" > "$dir/findings.json"
rm -f "$out"
label="cluster"; [ "$source" = files ] && label="manifests"
printf 'pqc-k8s-readiness: %s, profile %s, secret inspection %s\n' "$label" "$profile" "$( [ "$inspect" = true ] && echo on || echo off)"
[ -s "$dir/collect.log" ] && sed 's/^/  note: /' "$dir/collect.log"
jqc -r 'include "checks"; unparsed | "  note: check by hand, its YAML was not parsed (no yq or PyYAML): ConfigMap \(.)"' "$all"
echo
jq -r -L "$here" --arg min "$min" 'include "checks";
  ({"info": 0, "warning": 1, "error": 2}[$min]) as $m | map(select(rank >= $m)) | text' "$dir/findings.json"
printf 'scanned %s\n' "$(jqc -r 'include "checks"; scanned' "$all")"
jq -r --arg min "$min" '
  ({"info": 0, "warning": 1, "error": 2}[$min]) as $m
  | [.[] | select(.severity == "error")] as $e | [.[] | select(.severity == "warning")] as $w | [.[] | select(.severity == "info")] as $i
  | ([.[] | select(({"info": 0, "warning": 1, "error": 2}[.severity]) < $m)] | length) as $hidden
  | "\($e | length) errors, \($w | length) warnings, \($i | length) info" + (if $hidden > 0 then " (\($hidden) hidden by --min-severity)" else "" end)' "$dir/findings.json"
