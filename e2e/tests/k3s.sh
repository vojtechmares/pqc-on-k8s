#!/usr/bin/env bash
# K3s, single server with SQLite. Checks what the distribution guide says about K3s: ECDSA
# P-256 CAs and an RSA 2048 service account key, Secrets not encrypted until
# secrets-encryption, the hybrid key exchange on the API server and the kubelet, K3s's
# TLS 1.2 cipher suites, the curve settings in config.yaml and kubelet.conf.d, the service
# account key rotation and custom P-384 CAs. Then what pqc-check sees.

source "$(dirname "$0")/../lib.sh"

teardown() { k3s_down; rm -rf /opt/k3s; remove_tools; }

tls=/var/lib/rancher/k3s/server/tls
db=/var/lib/rancher/k3s/server/db/state.db

# kine_secret NAME prints how SQLite holds Secret default/NAME: encrypted, plain or missing.
kine_secret() {
	python3 -I - "$db" "/registry/secrets/default/$1" <<-'EOF'
		import sqlite3, sys
		db = sqlite3.connect(sys.argv[1])
		row = db.execute("SELECT value FROM kine WHERE name = ? ORDER BY id DESC LIMIT 1", (sys.argv[2],)).fetchone()
		print("missing" if row is None or row[0] is None else ("encrypted" if b"k8s:enc:" in bytes(row[0]) else "plain"))
	EOF
}

k3s_restart() {
	systemctl restart k3s
	sleep 10
	retry 180 kubectl get --raw /readyz || die "K3s did not come back"
	wait_nodes_ready
	retry 60 bash -c '[[ $(timeout 5 openssl s_client -connect 127.0.0.1:10250 </dev/null 2>&1) == *"Cipher is"* ]]'
}

e2e_setup
install_kubectl

log "K3s $K3S_VERSION, default settings"
k3s_up
info "$(k3s --version | head -1)"

log "Keys"
for c in server-ca.crt client-ca.crt request-header-ca.crt; do
	expect_eq "K3s: $c" "$(cert_key "$tls/$c")" EC-P-256
done
expect_eq "K3s: service.key" "$(privkey_key "$tls/service.key")" RSA-2048
expect_eq "K3s: kube-root-ca.crt" "$(root_ca_key)" EC-P-256
expect_eq "K3s: /openid/v1/jwks" "$(jwks_keys | sort -u | tr '\n' ' ')" "RSA-2048 "
info "K3s serving certificate on 6443: $(openssl s_client -connect 127.0.0.1:6443 </dev/null 2>/dev/null | openssl x509 -noout -text | key_desc)"

log "Secrets at rest"
kubectl create secret generic e2e-plain --from-literal=k=v >/dev/null
expect_eq "K3s default: Secret in SQLite" "$(kine_secret e2e-plain)" plain
info "$(k3s secrets-encrypt status 2>&1 | head -2 | tr '\n' ' ')"

log "TLS"
expect_eq "kube-apiserver, OpenSSL's default groups" "$(tls_group 127.0.0.1:6443)" "$HYBRID"
expect_eq "kubelet, OpenSSL's default groups" "$(tls_group 127.0.0.1:10250)" "$HYBRID"
expect_eq "kube-apiserver, TLS 1.2 with an ECDHE AES-GCM suite" "$(tls_accepts 127.0.0.1:6443 -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256)" ok
expect_eq "kube-apiserver, TLS 1.2 with an ECDHE ChaCha20 suite" "$(tls_accepts 127.0.0.1:6443 -tls1_2 -cipher ECDHE-ECDSA-CHACHA20-POLY1305)" ok
expect_eq "kube-apiserver, TLS 1.2 with an ECDHE AES-CBC suite" "$(tls_accepts 127.0.0.1:6443 -tls1_2 -cipher ECDHE-ECDSA-AES128-SHA)" fail
expect_eq "kube-apiserver, TLS 1.1" "$(tls_accepts 127.0.0.1:6443 -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0')" fail

log "pqc-check, default settings"
json=$(pqc_scan)
pqc_print "$json"
expect_eq "pqc-check: PQC012 on the service account issuer keys" "$(pqc_has "$json" PQC012 ServiceAccountIssuerKeys '.*')" yes
expect_eq "pqc-check: no PQC012 on kube-root-ca.crt, baseline" "$(pqc_has "$json" PQC012 ConfigMap '^kube-root-ca.crt$')" no
expect_eq "pqc-check: no PQC013, K3s has no API server Pod" "$(pqc_has "$json" PQC013 '.*' '.*')" no
expect_eq "K3s: no kube-apiserver Pod" "$(kubectl -n kube-system get pods -o name | grep -c kube-apiserver)" 0
json=$(pqc_scan --profile strict)
expect_eq "pqc-check strict: PQC012 on kube-root-ca.crt (P-256)" "$(pqc_has "$json" PQC012 ConfigMap '^kube-root-ca.crt$')" yes

log "Curves through config.yaml and kubelet.conf.d"
mkdir -p /var/lib/rancher/k3s/agent/etc/kubelet.conf.d
cat >/etc/rancher/k3s/config.yaml <<-'EOF'
	kube-apiserver-arg:
	  - "tls-curve-preferences=23"
EOF
cat >/var/lib/rancher/k3s/agent/etc/kubelet.conf.d/99-e2e.conf <<-'EOF'
	apiVersion: kubelet.config.k8s.io/v1beta1
	kind: KubeletConfiguration
	tlsCurvePreferences: [23]
EOF
k3s_restart
# Clients reach 6443, the K3s supervisor, which proxies to kube-apiserver on 127.0.0.1:6444.
# kube-apiserver-arg changes only the API server's own listener.
expect_eq "kube-apiserver listens on 127.0.0.1:6444" "$(ss -ltn | grep -c '127.0.0.1:6444 ')" 1
expect_eq "kube-apiserver-arg tls-curve-preferences=23, 6444, hybrid only client" "$(tls_group 127.0.0.1:6444 "$HYBRID")" fail
expect_match "kube-apiserver-arg tls-curve-preferences=23, 6444, default client" "$(tls_group 127.0.0.1:6444)" "$P256"
expect_eq "kube-apiserver-arg tls-curve-preferences=23, 6443 (supervisor), default client" "$(tls_group 127.0.0.1:6443)" "$HYBRID"
expect_eq "kubelet.conf.d tlsCurvePreferences [23], hybrid only client" "$(tls_group 127.0.0.1:10250 "$HYBRID")" fail
expect_match "kubelet.conf.d tlsCurvePreferences [23], default client" "$(tls_group 127.0.0.1:10250)" "$P256"
json=$(pqc_scan)
expect_eq "pqc-check does not see K3s curve settings (documented as not visible)" "$(pqc_has "$json" PQC009 '.*' '.*')" no
cat >/etc/rancher/k3s/config.yaml <<-'EOF'
	kube-apiserver-arg:
	  - "tls-curve-preferences=4588,23"
EOF
sed -i 's/\[23\]/[4588, 23]/' /var/lib/rancher/k3s/agent/etc/kubelet.conf.d/99-e2e.conf
k3s_restart
expect_eq "kube-apiserver-arg tls-curve-preferences=4588,23, 6444, default client" "$(tls_group 127.0.0.1:6444)" "$HYBRID"
expect_eq "kubelet.conf.d tlsCurvePreferences [4588, 23], default client" "$(tls_group 127.0.0.1:10250)" "$HYBRID"
rm -f /etc/rancher/k3s/config.yaml /var/lib/rancher/k3s/agent/etc/kubelet.conf.d/99-e2e.conf

log "Service account key rotation with the guide's commands, RSA 4096"
token_before=$(kubectl create token default)
mkdir -p /opt/k3s/server/tls
OPENSSL_GENRSA_FLAGS=""
openssl version | grep -qF 'OpenSSL 3' && OPENSSL_GENRSA_FLAGS=-traditional
openssl genrsa ${OPENSSL_GENRSA_FLAGS:-} -out /opt/k3s/server/tls/service.key 4096 2>/dev/null
cat "$tls/service.key" >>/opt/k3s/server/tls/service.key
if out=$(k3s certificate rotate-ca --path=/opt/k3s/server 2>&1); then
	pass "k3s certificate rotate-ca --path=/opt/k3s/server"
else
	fail "k3s certificate rotate-ca: $(tail -3 <<<"$out")"
fi
k3s_restart
expect_eq "after rotation: /openid/v1/jwks" "$(jwks_keys | sort | tr '\n' ' ')" "RSA-2048 RSA-4096 "
token_after=$(kubectl create token default)
signing_kid=$(cut -d. -f1 <<<"$token_after" | tr '_-' '/+' | base64 -d 2>/dev/null | jq -r .kid)
expect_eq "after rotation: new tokens are signed with the RSA 4096 key" \
	"$(kubectl get --raw /openid/v1/jwks | jq -r --arg k "$signing_kid" '.keys[] | select(.kid == $k) | ((.n | length) * 3 / 4 | floor) * 8')" 4096
expect_eq "after rotation: a token signed with the old key still works" \
	"$(kubectl --token="$token_before" --server=https://127.0.0.1:6443 --insecure-skip-tls-verify get --raw /version -o json >/dev/null 2>&1 && echo ok || kubectl --kubeconfig=/dev/null --token="$token_before" --server=https://127.0.0.1:6443 --insecure-skip-tls-verify auth whoami >/dev/null 2>&1 && echo ok || echo rejected)" ok

log "Secrets encryption turned on later"
echo "secrets-encryption: true" >/etc/rancher/k3s/config.yaml
k3s_restart
info "$(k3s secrets-encrypt status 2>&1 | head -3 | tr '\n' ' ')"
expect_match "K3s secrets-encrypt status" "$(k3s secrets-encrypt status 2>&1 | head -1)" 'Enabled'
kubectl create secret generic e2e-encrypted --from-literal=k=v >/dev/null
expect_eq "secrets-encryption: new Secret in SQLite" "$(kine_secret e2e-encrypted)" encrypted
expect_eq "secrets-encryption: old Secret in SQLite before it is rewritten" "$(kine_secret e2e-plain)" plain
kubectl get secret e2e-plain -o json | kubectl replace -f - >/dev/null
expect_eq "secrets-encryption: old Secret after kubectl replace" "$(kine_secret e2e-plain)" encrypted
info "provider: $(jq -r '.resources[0].providers[0] | keys[0]' /var/lib/rancher/k3s/server/cred/encryption-config.json 2>/dev/null)"
expect_eq "secrets-encryption: default provider" \
	"$(jq -r '.resources[0].providers[0] | keys[0]' /var/lib/rancher/k3s/server/cred/encryption-config.json)" aescbc
expect_eq "secrets-encryption: key length in bytes" \
	"$(jq -r '.resources[0].providers[0].aescbc.keys[0].secret' /var/lib/rancher/k3s/server/cred/encryption-config.json | base64 -d | wc -c)" 32

log "K3s $K3S_VERSION with custom P-384 CAs from generate-custom-ca-certs.sh"
k3s_down
rm -rf /opt/k3s
mkdir -p "$tls"
curl -fsSLo "$E2E_WORK/generate-custom-ca-certs.sh" "https://raw.githubusercontent.com/k3s-io/k3s/${K3S_VERSION/+/%2B}/contrib/util/generate-custom-ca-certs.sh" ||
	die "generate-custom-ca-certs.sh download failed"
gen=$E2E_WORK/generate-custom-ca-certs.sh
expect_eq "generate-custom-ca-certs.sh: root and intermediate CA keys" \
	"$(grep -cE 'genrsa .*-out (root|intermediate)-ca\.key 4096' "$gen")" 2
# The cluster CAs use the curve of ecparam; the root and intermediate are RSA 4096 and go
# into kube-root-ca.crt as the chain, so the strict profile needs them on P-384 too.
sed -i 's/prime256v1/secp384r1/g' "$gen"
sed -i -E 's/genrsa \$\{OPENSSL_GENRSA_FLAGS:-\} -out (root|intermediate)-ca\.key 4096/ecparam -name secp384r1 -genkey -noout -out \1-ca.key/' "$gen"
(cd "$E2E_WORK" && DATA_DIR=/var/lib/rancher/k3s bash generate-custom-ca-certs.sh >/dev/null 2>&1) || fail "generate-custom-ca-certs.sh"
k3s_up
for c in root-ca.pem intermediate-ca.pem server-ca.crt client-ca.crt request-header-ca.crt; do
	expect_eq "K3s custom CAs: $c" "$(cert_key "$tls/$c")" EC-P-384
done
expect_eq "K3s custom CAs: certificates in kube-root-ca.crt" \
	"$(kubectl -n kube-system get cm kube-root-ca.crt -o jsonpath='{.data.ca\.crt}' | grep -c 'BEGIN CERTIFICATE')" 3
info "K3s custom CAs: serving certificate on 6443: $(openssl s_client -connect 127.0.0.1:6443 </dev/null 2>/dev/null | openssl x509 -noout -text | key_desc)"
json=$(pqc_scan --profile strict)
pqc_print "$json"
expect_eq "pqc-check strict, custom P-384 chain: no PQC012 on kube-root-ca.crt" "$(pqc_has "$json" PQC012 ConfigMap '^kube-root-ca.crt$')" no
