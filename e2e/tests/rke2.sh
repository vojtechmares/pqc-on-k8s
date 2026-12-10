#!/usr/bin/env bash
# RKE2, single server. Checks what the distribution guide says about RKE2: ECDSA P-256 CAs
# and an RSA 2048 service account key, Secrets encrypted with aescbc by default, the hybrid
# key exchange on the API server and the kubelet, the API server as a static Pod, and the
# curve settings in config.yaml and kubelet.conf.d. Then what pqc-check and the platform
# policies report on it.

source "$(dirname "$0")/../lib.sh"

teardown() {
	[[ -x /usr/local/bin/rke2-uninstall.sh ]] && /usr/local/bin/rke2-uninstall.sh >/dev/null 2>&1
	rm -rf /etc/rancher /var/lib/rancher
	host_net_cleanup
	remove_tools
}

tls=/var/lib/rancher/rke2/server/tls

rke2_restart() {
	systemctl restart rke2-server || die "rke2-server did not restart"
	retry 300 kubectl get --raw /readyz || die "RKE2 did not come back"
	wait_nodes_ready
	retry 120 bash -c '[[ $(timeout 5 openssl s_client -connect 127.0.0.1:10250 </dev/null 2>&1) == *"Cipher is"* ]]'
}

# etcd_secret NAME prints "encrypted" when etcd holds Secret default/NAME encrypted.
etcd_secret() {
	local raw
	raw=$(kubectl -n kube-system exec "etcd-$node" -- etcdctl --cacert="$tls/etcd/server-ca.crt" \
		--cert="$tls/etcd/server-client.crt" --key="$tls/etcd/server-client.key" \
		get "/registry/secrets/default/$1" 2>/dev/null | tr -d '\0')
	if [[ -z $raw ]]; then echo missing; elif grep -q 'k8s:enc:' <<<"$raw"; then echo encrypted; else echo plain; fi
}

e2e_setup
install_kubectl
install_yq

log "RKE2 $RKE2_VERSION"
curl -sfL https://get.rke2.io | INSTALL_RKE2_VERSION="$RKE2_VERSION" sh - >/dev/null || die "RKE2 install failed"
systemctl enable --now rke2-server >/dev/null 2>&1 || die "rke2-server did not start"
export KUBECONFIG=/etc/rancher/rke2/rke2.yaml
retry 300 kubectl get nodes || die "RKE2 API not reachable"
wait_nodes_ready 600
wait_kube_system 600
node=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
info "$(rke2 --version | head -1)"

log "Keys"
for c in server-ca.crt client-ca.crt request-header-ca.crt etcd/server-ca.crt etcd/peer-ca.crt; do
	expect_eq "RKE2: $c" "$(cert_key "$tls/$c")" EC-P-256
done
expect_eq "RKE2: service.key" "$(privkey_key "$tls/service.key")" RSA-2048
expect_eq "RKE2: kube-root-ca.crt" "$(root_ca_key)" EC-P-256
expect_eq "RKE2: /openid/v1/jwks" "$(jwks_keys | sort -u | tr '\n' ' ')" "RSA-2048 "

log "Secrets at rest"
cmd=$(kubectl -n kube-system get pod "kube-apiserver-$node" -o json | jq -r '.spec.containers[0] | (.command + .args) | join(" ")')
info "API server command: ${cmd:0:120}..."
expect_match "RKE2: kube-apiserver mirror Pod command" "$(kubectl -n kube-system get pod "kube-apiserver-$node" -o jsonpath='{.spec.containers[0].command[0]}')" 'kube-apiserver$'
expect_match "RKE2: --encryption-provider-config on the mirror Pod" "$cmd" '--encryption-provider-config='
expect_eq "RKE2: default provider" \
	"$(jq -r '.resources[0].providers[0] | keys[0]' /var/lib/rancher/rke2/server/cred/encryption-config.json)" aescbc
expect_eq "RKE2: key length in bytes" \
	"$(jq -r '.resources[0].providers[0].aescbc.keys[0].secret' /var/lib/rancher/rke2/server/cred/encryption-config.json | base64 -d | wc -c)" 32
kubectl create secret generic e2e-secret --from-literal=k=v >/dev/null
expect_eq "RKE2: Secret in etcd" "$(etcd_secret e2e-secret)" encrypted
info "$(rke2 secrets-encrypt status 2>&1 | head -2 | tr '\n' ' ')"

log "TLS"
expect_eq "kube-apiserver, OpenSSL's default groups" "$(tls_group 127.0.0.1:6443)" "$HYBRID"
expect_eq "kubelet, OpenSSL's default groups" "$(tls_group 127.0.0.1:10250)" "$HYBRID"
expect_eq "kube-apiserver, TLS 1.2 with an ECDHE AES-CBC suite" "$(tls_accepts 127.0.0.1:6443 -tls1_2 -cipher ECDHE-ECDSA-AES128-SHA)" fail

log "pqc-check, default settings"
json=$(pqc_scan)
pqc_print "$json"
expect_eq "pqc-check: PQC012 on the service account issuer keys" "$(pqc_has "$json" PQC012 ServiceAccountIssuerKeys '.*')" yes
expect_eq "pqc-check: no PQC012 on kube-root-ca.crt, baseline" "$(pqc_has "$json" PQC012 ConfigMap '^kube-root-ca.crt$')" no
expect_eq "pqc-check: no PQC013 on the API server Pod" "$(pqc_has "$json" PQC013 Pod '.*')" no
expect_eq "pqc-check: no PQC009 on default settings" "$(pqc_has "$json" PQC009 '.*' '.*')" no

log "Kyverno platform policies"
install_kyverno kube-system
apply_policies -k "$E2E_ROOT/policy/kyverno/platform"
wait_policies_ready 180 || fail "platform policies not ready"
expect_eq "report: kube-apiserver mirror Pod, encryption at rest" \
	"$(wait_policy_result 180 Pod kube-system "kube-apiserver-$node" pqc-kube-apiserver-encryption-at-rest)" pass
expect_eq "report: kube-apiserver mirror Pod, curves" \
	"$(wait_policy_result 180 Pod kube-system "kube-apiserver-$node" pqc-control-plane-curve-preferences)" pass

log "Curves through config.yaml and kubelet.conf.d"
mkdir -p /var/lib/rancher/rke2/agent/etc/kubelet.conf.d
cat >/etc/rancher/rke2/config.yaml <<-'EOF'
	kube-apiserver-arg:
	  - "tls-curve-preferences=23"
EOF
cat >/var/lib/rancher/rke2/agent/etc/kubelet.conf.d/99-e2e.conf <<-'EOF'
	apiVersion: kubelet.config.k8s.io/v1beta1
	kind: KubeletConfiguration
	tlsCurvePreferences: [23]
EOF
rke2_restart
retry 180 bash -c "kubectl -n kube-system get pod kube-apiserver-$node -o yaml | grep -q -- '--tls-curve-preferences=23'" ||
	fail "mirror Pod does not show --tls-curve-preferences=23"
expect_eq "kube-apiserver-arg tls-curve-preferences=23, hybrid only client" "$(tls_group 127.0.0.1:6443 "$HYBRID")" fail
expect_match "kube-apiserver-arg tls-curve-preferences=23, default client" "$(tls_group 127.0.0.1:6443)" "$P256"
expect_eq "kubelet.conf.d tlsCurvePreferences [23], hybrid only client" "$(tls_group 127.0.0.1:10250 "$HYBRID")" fail
expect_match "kubelet.conf.d tlsCurvePreferences [23], default client" "$(tls_group 127.0.0.1:10250)" "$P256"
expect_eventually "report: mirror Pod with --tls-curve-preferences=23" 180 fail \
	policy_result Pod kube-system "kube-apiserver-$node" pqc-control-plane-curve-preferences
json=$(pqc_scan)
expect_eq "pqc-check: PQC009 on the mirror Pod" "$(pqc_has "$json" PQC009 Pod "^kube-apiserver-$node\$")" yes
expect_eq "pqc-check: kubelet curves not visible (documented)" "$(pqc_has "$json" PQC009 ConfigMap '.*')" no

cat >/etc/rancher/rke2/config.yaml <<-'EOF'
	kube-apiserver-arg:
	  - "tls-curve-preferences=4588,23"
EOF
sed -i 's/\[23\]/[4588, 23]/' /var/lib/rancher/rke2/agent/etc/kubelet.conf.d/99-e2e.conf
rke2_restart
retry 180 bash -c "kubectl -n kube-system get pod kube-apiserver-$node -o yaml | grep -q -- '--tls-curve-preferences=4588,23'" ||
	fail "mirror Pod does not show --tls-curve-preferences=4588,23"
expect_eq "kube-apiserver-arg tls-curve-preferences=4588,23, default client" "$(tls_group 127.0.0.1:6443)" "$HYBRID"
expect_eq "kubelet.conf.d tlsCurvePreferences [4588, 23], default client" "$(tls_group 127.0.0.1:10250)" "$HYBRID"
expect_eventually "report: mirror Pod with --tls-curve-preferences=4588,23" 180 pass \
	policy_result Pod kube-system "kube-apiserver-$node" pqc-control-plane-curve-preferences
