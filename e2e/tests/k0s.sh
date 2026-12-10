#!/usr/bin/env bash
# k0s, one controller with a worker. Checks what the distribution guide says about k0s:
# RSA 2048 keys, Secrets not encrypted, the hybrid key exchange, TLS 1.2 minimum and
# cipher suites, the worker-config ConfigMaps, the curve settings and encryption at rest
# in k0s.yaml, and the in-cluster ClusterConfig of dynamic configuration. Then what
# pqc-check and the platform policies report on it.

source "$(dirname "$0")/../lib.sh"

teardown() {
	if command -v k0s >/dev/null; then
		k0s stop >/dev/null 2>&1
		k0s reset >/dev/null 2>&1
	fi
	rm -f /usr/local/bin/k0s
	rm -rf /etc/k0s /var/lib/k0s /run/k0s /var/lib/kubelet
	# k0s reset leaves kube-proxy's iptables-legacy chains and kube-router's routing rule.
	host_net_cleanup
	remove_tools
}

pki=/var/lib/k0s/pki
cfg=/etc/k0s/k0s.yaml

k0s_up() {
	k0s install controller --enable-worker --no-taints -c "$cfg" "$@" >/dev/null || die "k0s install failed"
	# systemd keeps the failed state of a unit with the same name from before a k0s reset.
	systemctl reset-failed k0scontroller 2>/dev/null
	k0s start || { journalctl -u k0scontroller --no-pager -n 20 | cut -c1-200; die "k0s start failed"; }
	retry 300 bash -c 'k0s kubeconfig admin >/dev/null 2>&1' || die "k0s did not start"
	k0s kubeconfig admin >"$E2E_WORK/kubeconfig"
	export KUBECONFIG=$E2E_WORK/kubeconfig
	retry 300 kubectl get nodes || die "k0s API not reachable"
	wait_nodes_ready 600
	wait_kube_system 600
}

k0s_restart() {
	k0s stop
	sleep 5
	k0s start
	retry 300 kubectl get --raw /readyz || die "k0s did not come back"
	wait_nodes_ready
	retry 180 bash -c '[[ $(timeout 5 openssl s_client -connect 127.0.0.1:10250 </dev/null 2>&1) == *"Cipher is"* ]]'
}

apiserver_args() { ps -eo args | grep '[k]ube-apiserver ' | head -1; }

# etcd_secret NAME prints "encrypted" when etcd holds Secret default/NAME encrypted.
etcd_secret() {
	local raw
	raw=$(etcdctl --endpoints=https://127.0.0.1:2379 --cacert="$pki/etcd/ca.crt" \
		--cert="$pki/apiserver-etcd-client.crt" --key="$pki/apiserver-etcd-client.key" \
		get "/registry/secrets/default/$1" 2>/dev/null | tr -d '\0')
	if [[ -z $raw ]]; then echo missing; elif grep -q 'k8s:enc:' <<<"$raw"; then echo encrypted; else echo plain; fi
}

e2e_setup
install_kubectl
install_yq

log "k0s $K0S_VERSION"
curl -fsSLo /usr/local/bin/k0s "https://github.com/k0sproject/k0s/releases/download/${K0S_VERSION/+/%2B}/k0s-${K0S_VERSION/+/%2B}-amd64" ||
	die "k0s download failed"
chmod +x /usr/local/bin/k0s
mkdir -p /etc/k0s
k0s config create >"$cfg"
k0s_up
info "$(k0s version)"
etcd_version=$(/var/lib/k0s/bin/etcd --version | sed -n 's/^etcd Version: //p')
curl -fsSL "https://github.com/etcd-io/etcd/releases/download/v$etcd_version/etcd-v$etcd_version-linux-amd64.tar.gz" |
	tar -xz -C "$E2E_TOOLS" --strip-components=1 "etcd-v$etcd_version-linux-amd64/etcdctl" || die "etcdctl download failed"

log "Keys"
for c in ca.crt etcd/ca.crt front-proxy-ca.crt server.crt; do
	expect_eq "k0s: $c" "$(cert_key "$pki/$c")" RSA-2048
done
expect_eq "k0s: sa.key" "$(privkey_key "$pki/sa.key")" RSA-2048
expect_eq "k0s: kube-root-ca.crt" "$(root_ca_key)" RSA-2048
expect_eq "k0s: /openid/v1/jwks" "$(jwks_keys | sort -u | tr '\n' ' ')" "RSA-2048 "

log "Secrets at rest and TLS flags"
args=$(apiserver_args)
expect_eq "k0s: no API server Pod" "$(kubectl -n kube-system get pods -o name | grep -c kube-apiserver)" 0
expect_eq "k0s: --encryption-provider-config on the API server process" "$(grep -c -- '--encryption-provider-config' <<<"$args")" 0
expect_match "k0s: --tls-min-version on the API server process" "$args" '--tls-min-version=VersionTLS12'
expect_match "k0s: --tls-cipher-suites on the API server process" "$args" '--tls-cipher-suites='
kubectl create secret generic e2e-plain --from-literal=k=v >/dev/null
expect_eq "k0s default: Secret in etcd" "$(etcd_secret e2e-plain)" plain

log "worker-config ConfigMaps"
profiles=$(kubectl -n kube-system get cm -l k0s.k0sproject.io/worker-profile -o name | sort | tr '\n' ' ')
info "worker profile ConfigMaps: $profiles"
default_cm=$(kubectl -n kube-system get cm -l k0s.k0sproject.io/worker-profile=default -o jsonpath='{.items[0].metadata.name}')
expect_match "k0s: default worker profile ConfigMap name" "$default_cm" '^worker-config-default-1\.[0-9]+$'
kubelet_json=$(kubectl -n kube-system get cm "$default_cm" -o jsonpath='{.data.kubeletConfiguration}')
expect_eq "k0s: default profile tlsMinVersion" "$(jq -r .tlsMinVersion <<<"$kubelet_json")" VersionTLS12
expect_match "k0s: default profile tlsCipherSuites" "$(jq -r '.tlsCipherSuites | length' <<<"$kubelet_json")" '^[1-9][0-9]*$'
expect_eq "k0s: default profile tlsCurvePreferences" "$(jq -r '.tlsCurvePreferences // "unset"' <<<"$kubelet_json")" unset

log "TLS"
expect_eq "kube-apiserver, OpenSSL's default groups" "$(tls_group 127.0.0.1:6443)" "$HYBRID"
expect_eq "kubelet, OpenSSL's default groups" "$(tls_group 127.0.0.1:10250)" "$HYBRID"
expect_eq "kube-apiserver, TLS 1.2 with an ECDHE suite" "$(tls_accepts 127.0.0.1:6443 -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256)" ok
expect_eq "kube-apiserver, TLS 1.2 with a non-ECDHE suite" "$(tls_accepts 127.0.0.1:6443 -tls1_2 -cipher AES128-SHA)" fail

log "pqc-check, default settings"
json=$(pqc_scan)
pqc_print "$json"
expect_eq "pqc-check: PQC012 on kube-root-ca.crt" "$(pqc_has "$json" PQC012 ConfigMap '^kube-root-ca.crt$')" yes
expect_eq "pqc-check: PQC012 on the service account issuer keys" "$(pqc_has "$json" PQC012 ServiceAccountIssuerKeys '.*')" yes
expect_eq "pqc-check: no PQC009 on default settings" "$(pqc_has "$json" PQC009 '.*' '.*')" no
json=$(pqc_scan -f "$cfg")
pqc_print "$json"
expect_eq "pqc-check -f k0s.yaml: PQC013" "$(pqc_has "$json" PQC013 ClusterConfig '.*')" yes

log "Kyverno platform policies"
install_kyverno kube-system
apply_policies -k "$E2E_ROOT/policy/kyverno/platform"
wait_policies_ready 180 || fail "platform policies not ready"
expect_eq "report: $default_cm" "$(wait_policy_result 180 ConfigMap kube-system "$default_cm" pqc-k0s-kubelet-curve-preferences)" pass

log "Curves through k0s.yaml spec.api.extraArgs and workerProfiles"
yq -i '.spec.api.extraArgs."tls-curve-preferences" = "23" | .spec.workerProfiles = [{"name": "default", "values": {"tlsCurvePreferences": [23]}}]' "$cfg"
k0s_restart
expect_match "k0s spec.api.extraArgs tls-curve-preferences=23 on the process" "$(apiserver_args)" '--tls-curve-preferences=23'
expect_eq "kube-apiserver tls-curve-preferences=23, hybrid only client" "$(tls_group 127.0.0.1:6443 "$HYBRID")" fail
expect_match "kube-apiserver tls-curve-preferences=23, default client" "$(tls_group 127.0.0.1:6443)" "$P256"
expect_eventually "k0s workerProfiles default: tlsCurvePreferences in $default_cm" 180 "[23]" \
	bash -c "kubectl -n kube-system get cm $default_cm -o jsonpath='{.data.kubeletConfiguration}' | jq -c .tlsCurvePreferences"
kubelet_json=$(kubectl -n kube-system get cm "$default_cm" -o jsonpath='{.data.kubeletConfiguration}')
expect_eq "k0s workerProfiles default: tlsMinVersion kept" "$(jq -r .tlsMinVersion <<<"$kubelet_json")" VersionTLS12
# The worker reads its profile when it starts, which can be before the controller has
# written the new one, so restart once the ConfigMap holds it.
k0s_restart
expect_eq "kubelet tlsCurvePreferences [23], hybrid only client" "$(tls_group 127.0.0.1:10250 "$HYBRID")" fail
expect_match "kubelet tlsCurvePreferences [23], default client" "$(tls_group 127.0.0.1:10250)" "$P256"
expect_eventually "report: $default_cm with tlsCurvePreferences [23]" 180 fail \
	policy_result ConfigMap kube-system "$default_cm" pqc-k0s-kubelet-curve-preferences
json=$(pqc_scan)
expect_eq "pqc-check: PQC009 on $default_cm" "$(pqc_has "$json" PQC009 ConfigMap "^$default_cm\$")" yes
json=$(pqc_scan -f "$cfg")
expect_eq "pqc-check -f k0s.yaml: PQC009 for spec.api" "$(pqc_has "$json" PQC009 ClusterConfig '.*' 'spec.api')" yes
expect_eq "pqc-check -f k0s.yaml: PQC009 for the worker profile" "$(pqc_has "$json" PQC009 ClusterConfig '.*' 'workerProfiles')" yes

log "Encryption at rest through k0s.yaml spec.api.extraArgs"
cat >/etc/k0s/encryption.yaml <<-EOF
	apiVersion: apiserver.config.k8s.io/v1
	kind: EncryptionConfiguration
	resources:
	  - resources: [secrets]
	    providers:
	      - aescbc:
	          keys:
	            - name: key1
	              secret: $(head -c 32 /dev/urandom | base64)
	      - identity: {}
EOF
chmod 600 /etc/k0s/encryption.yaml
yq -i 'del(.spec.api.extraArgs."tls-curve-preferences") | del(.spec.workerProfiles) | .spec.api.extraArgs."encryption-provider-config" = "/etc/k0s/encryption.yaml"' "$cfg"
k0s stop
sleep 5
k0s start
# k0s runs the API server as the user kube-apiserver, which cannot read a root-only file.
if retry 90 kubectl get --raw /readyz; then
	fail "k0s: the API server started with a root-only EncryptionConfiguration, expected it not to"
else
	pass "k0s: the API server does not start with a root-only EncryptionConfiguration"
fi
expect_eq "k0s: the API server runs as user kube-apiserver" "$(id -u kube-apiserver >/dev/null 2>&1 && echo exists)" exists
chown kube-apiserver /etc/k0s/encryption.yaml
retry 180 kubectl get --raw /readyz || die "k0s API server did not come back with the file owned by kube-apiserver"
pass "k0s: the API server starts with the EncryptionConfiguration owned by kube-apiserver, mode 600"
wait_nodes_ready
expect_match "k0s spec.api.extraArgs encryption-provider-config on the process" "$(apiserver_args)" '--encryption-provider-config=/etc/k0s/encryption.yaml'
kubectl create secret generic e2e-encrypted --from-literal=k=v >/dev/null
expect_eq "k0s with an EncryptionConfiguration: new Secret in etcd" "$(etcd_secret e2e-encrypted)" encrypted
json=$(pqc_scan -f "$cfg")
expect_eq "pqc-check -f k0s.yaml with encryption-provider-config: no PQC013" "$(pqc_has "$json" PQC013 ClusterConfig '.*')" no

log "k0s $K0S_VERSION with dynamic configuration"
k0s stop >/dev/null 2>&1
k0s reset >/dev/null 2>&1
rm -rf /var/lib/k0s
host_net_cleanup
k0s config create >"$cfg"
k0s_up --enable-dynamic-config
retry 120 kubectl -n kube-system get clusterconfigs.k0s.k0sproject.io k0s || fail "no ClusterConfig in the cluster"
expect_eq "k0s dynamic configuration: in-cluster ClusterConfig has no spec.api" \
	"$(kubectl -n kube-system get clusterconfigs.k0s.k0sproject.io k0s -o json | jq -c '.spec.api // "absent"')" '"absent"'
json=$(pqc_scan)
expect_eq "pqc-check, dynamic configuration: no PQC013 on the in-cluster ClusterConfig" "$(pqc_has "$json" PQC013 ClusterConfig '.*')" no
kubectl -n kube-system patch clusterconfigs.k0s.k0sproject.io k0s --type merge \
	-p '{"spec":{"workerProfiles":[{"name":"default","values":{"tlsCurvePreferences":[23]}}]}}' >/dev/null
default_cm=$(kubectl -n kube-system get cm -l k0s.k0sproject.io/worker-profile=default -o jsonpath='{.items[0].metadata.name}')
expect_eventually "k0s dynamic configuration: workerProfiles reconciled into $default_cm" 120 "[23]" \
	bash -c "kubectl -n kube-system get cm $default_cm -o jsonpath='{.data.kubeletConfiguration}' | jq -c .tlsCurvePreferences"
json=$(pqc_scan)
expect_eq "pqc-check, dynamic configuration: PQC009 on the in-cluster ClusterConfig" "$(pqc_has "$json" PQC009 ClusterConfig '.*' 'workerProfiles')" yes
expect_eq "pqc-check, dynamic configuration: PQC009 on $default_cm" "$(pqc_has "$json" PQC009 ConfigMap "^$default_cm\$")" yes
