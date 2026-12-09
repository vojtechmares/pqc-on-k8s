#!/bin/sh
# pem-keys.sh - print the key and signature algorithm of every certificate and
# public key in PEM data on standard input, one line each:
#
#   CERT   key=RSA 2048     sig=sha256WithRSAEncryption  subject=CN = example.com
#   CERT   key=ECDSA P-384  sig=ecdsa-with-SHA384        subject=CN = ca
#   PUBKEY key=ECDSA P-256
#
# Usage:  <command that prints PEM> | sh pem-keys.sh
#
# A field that holds base64 encoded PEM, such as a caBundle, must be decoded
# first (base64 -d). Blocks other than CERTIFICATE, PUBLIC KEY and RSA PUBLIC
# KEY, including every private key block, are dropped by awk before anything
# else sees them, so a private key is never parsed or printed.
# Works with OpenSSL 1.1 to 4.x and with LibreSSL.
set -eu

command -v openssl >/dev/null 2>&1 || { echo "pem-keys.sh: openssl not found" >&2; exit 2; }

dir=$(mktemp -d 2>/dev/null || mktemp -d -t pemkeys)
trap 'rm -rf "$dir"' EXIT INT TERM

# Split the input into one file per public block, named 0001.CERTIFICATE and so on.
awk -v dir="$dir" '
  /^-----BEGIN (CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY)-----/ {
    n++; type = $0; sub(/^-----BEGIN /, "", type); sub(/-----.*$/, "", type); gsub(/ /, "_", type)
    file = sprintf("%s/%04d.%s", dir, n, type); keep = 1
  }
  keep { print > file }
  /^-----END / { if (keep) close(file); keep = 0 }
'

found=0
for f in "$dir"/*; do
  [ -e "$f" ] || continue
  found=1
  case "$f" in
    *.CERTIFICATE)    text=$(openssl x509 -noout -text -in "$f" 2>/dev/null) || { echo "CERT   unreadable"; continue; }
                      kind="CERT  " ;;
    *.PUBLIC_KEY)     text=$(openssl pkey -pubin -noout -text -in "$f" 2>/dev/null) || { echo "PUBKEY unreadable"; continue; }
                      kind="PUBKEY" ;;
    *.RSA_PUBLIC_KEY) text=$(openssl rsa -RSAPublicKey_in -noout -text -in "$f" 2>/dev/null) || { echo "PUBKEY unreadable"; continue; }
                      kind="PUBKEY" ;;
    *) continue ;;
  esac

  bits=$(printf '%s\n' "$text" | sed -n 's/.*Public-Key: (\([0-9][0-9]*\) bit).*/\1/p' | head -n 1)
  curve=$(printf '%s\n' "$text" | sed -n 's/.*NIST CURVE: *\(P-[0-9]*\).*/\1/p' | head -n 1)
  if [ -z "$curve" ]; then
    case $(printf '%s\n' "$text" | sed -n 's/.*ASN1 OID: *\([A-Za-z0-9]*\).*/\1/p' | head -n 1) in
      prime256v1|secp256r1) curve=P-256 ;;
      secp384r1)            curve=P-384 ;;
      secp521r1)            curve=P-521 ;;
    esac
  fi
  alg=$(printf '%s\n' "$text" | sed -n 's/.*Public Key Algorithm: *//p' | head -n 1)

  if printf '%s\n' "$text" | grep -qi 'ED25519'; then
    key="Ed25519"
  elif [ -n "$curve" ] || printf '%s\n' "$alg" | grep -qi 'ecPublicKey'; then
    key="ECDSA ${curve:-unknown curve}"
  elif [ -n "$bits" ] && { [ "$kind" = "PUBKEY" ] || printf '%s\n' "$alg" | grep -qi 'rsa'; }; then
    key="RSA $bits"
  else
    key="${alg:-unknown}"
  fi

  if [ "$kind" = "CERT  " ]; then
    sig=$(printf '%s\n' "$text" | sed -n 's/^ *Signature Algorithm: *//p' | head -n 1)
    subject=$(openssl x509 -noout -subject -in "$f" 2>/dev/null | sed 's/^subject= *//')
    if [ -z "$subject" ]; then
      # No subject, as in many cert-manager certificates: name the first DNS name instead.
      subject=$(printf '%s\n' "$text" | sed -n '/Subject Alternative Name/{n;p;}' | tr ',' '\n' \
        | sed -n 's/^ *DNS:\(.*\)$/\1/p' | head -n 1)
    fi
    weak=""
    if printf '%s\n' "$sig" | grep -Eqi 'md2|md5|sha1'; then weak=" WEAK-SIGNATURE"; fi
    echo "CERT   key=$key  sig=$sig$weak  subject=$subject"
  else
    echo "PUBKEY key=$key"
  fi
done

if [ "$found" -eq 0 ]; then
  echo "no certificate or public key found in the input" >&2
  exit 1
fi
