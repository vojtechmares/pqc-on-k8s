#!/usr/bin/env bash
# kubeadm with containerd and Flannel, single node. Checks what the distribution and
# control plane guides say about kubeadm: RSA 2048 keys by default and ECDSA P-384 with
# encryptionAlgorithm, Secrets not encrypted at rest, the hybrid key exchange on the API
# server and the kubelet, and the curve flags. Then what pqc-check and the platform
# policies report on it.

source "$(dirname "$0")/../lib.sh"

teardown() {
	kubeadm_reset
	systemctl stop kubelet containerd 2>/dev/null
	DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq kubelet kubeadm kubectl cri-tools kubernetes-cni containerd runc >/dev/null 2>&1
	DEBIAN_FRONTEND=noninteractive apt-get autoremove -y -qq >/dev/null 2>&1
	rm -f /etc/apt/sources.list.d/pqc-e2e-kubernetes.list /etc/apt/keyrings/pqc-e2e-kubernetes.gpg /etc/sysctl.d/99-pqc-e2e.conf
	rm -rf /etc/containerd /var/lib/containerd /run/containerd /opt/cni
	apt-get update -qq >/dev/null 2>&1
	sysctl --system >/dev/null 2>&1
	remove_tools
}

kubeadm_reset() {
	command -v kubeadm >/dev/null && kubeadm reset -f >/dev/null 2>&1
	rm -rf /etc/cni/net.d /var/lib/cni /etc/kubernetes /var/lib/kubelet /var/lib/etcd /root/.kube /run/flannel
	host_net_cleanup
}

kubeadm_packages() {
	modprobe overlay
	modprobe br_netfilter
	cat >/etc/sysctl.d/99-pqc-e2e.conf <<-'EOF'
		net.ipv4.ip_forward = 1
		net.bridge.bridge-nf-call-iptables = 1
		net.bridge.bridge-nf-call-ip6tables = 1
	EOF
	sysctl --system >/dev/null
	apt-get update -qq >/dev/null
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq containerd conntrack socat gpg >/dev/null || die "containerd install failed"
	mkdir -p /etc/containerd
	containerd config default >/etc/containerd/config.toml
	sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
	systemctl restart containerd
	local minor=${K8S_VERSION%.*}
	mkdir -p /etc/apt/keyrings
	curl -fsSL "https://pkgs.k8s.io/core:/stable:/$minor/deb/Release.key" | gpg --dearmor --yes -o /etc/apt/keyrings/pqc-e2e-kubernetes.gpg
	echo "deb [signed-by=/etc/apt/keyrings/pqc-e2e-kubernetes.gpg] https://pkgs.k8s.io/core:/stable:/$minor/deb/ /" \
		>/etc/apt/sources.list.d/pqc-e2e-kubernetes.list
	apt-get update -qq >/dev/null
	local v=${K8S_VERSION#v}
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "kubelet=$v-*" "kubeadm=$v-*" "kubectl=$v-*" kubernetes-cni >/dev/null ||
		die "kubeadm packages install failed"
	info "$(containerd --version)"
	info "kubeadm $(kubeadm version -o short)"
}

# kubeadm_config [ALGORITHM] [API_SERVER_YAML] writes the kubeadm configuration.
kubeadm_config() {
	local alg=${1:-} apiserver=${2:-}
	cat >"$E2E_WORK/kubeadm.yaml" <<-EOF
		apiVersion: kubeadm.k8s.io/v1beta4
		kind: InitConfiguration
		---
		apiVersion: kubeadm.k8s.io/v1beta4
		kind: ClusterConfiguration
		kubernetesVersion: $K8S_VERSION
		networking:
		  podSubnet: 10.244.0.0/16
	EOF
	[[ -n $alg ]] && echo "encryptionAlgorithm: $alg" >>"$E2E_WORK/kubeadm.yaml"
	[[ -n $apiserver ]] && printf 'apiServer:\n%s\n' "$apiserver" >>"$E2E_WORK/kubeadm.yaml"
	return 0
}

kubeadm_up() {
	kubeadm init --config "$E2E_WORK/kubeadm.yaml" >"$E2E_WORK/kubeadm-init.log" 2>&1 ||
		{ tail -30 "$E2E_WORK/kubeadm-init.log"; die "kubeadm init failed"; }
	export KUBECONFIG=/etc/kubernetes/admin.conf
	kubectl taint nodes --all node-role.kubernetes.io/control-plane- >/dev/null
	kubectl apply -f "https://github.com/flannel-io/flannel/releases/download/$FLANNEL_VERSION/kube-flannel.yml" >/dev/null ||
		die "Flannel install failed"
	wait_nodes_ready
	wait_kube_system
	node=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
}

# apiserver_phase API_SERVER_YAML regenerates the API server's static Pod with these
# settings and waits until it serves again.
apiserver_phase() {
	kubeadm_config "" "$1"
	kubeadm init phase control-plane apiserver --config "$E2E_WORK/kubeadm.yaml" >/dev/null || fail "kubeadm init phase control-plane apiserver"
	sleep 20
	retry 180 kubectl get --raw /readyz || die "API server did not come back"
	retry 120 bash -c "kubectl -n kube-system get pod kube-apiserver-$node -o yaml | grep -q -- '$2'" ||
		fail "mirror Pod does not show $2"
}

# etcd_secret NAME prints "encrypted" when etcd holds Secret default/NAME encrypted.
etcd_secret() {
	local raw
	raw=$(kubectl -n kube-system exec "etcd-$node" -- etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt \
		--cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key \
		get "/registry/secrets/default/$1" 2>/dev/null | tr -d '\0')
	if [[ -z $raw ]]; then echo missing; elif grep -q 'k8s:enc:' <<<"$raw"; then echo encrypted; else echo plain; fi
}

e2e_setup
install_yq
log "kubeadm $K8S_VERSION, default settings"
kubeadm_packages
kubeadm_config
kubeadm_up
pki=/etc/kubernetes/pki

log "Keys, default settings"
for c in ca.crt etcd/ca.crt front-proxy-ca.crt apiserver.crt apiserver-kubelet-client.crt etcd/server.crt front-proxy-client.crt; do
	expect_eq "kubeadm default: $c" "$(cert_key "$pki/$c")" RSA-2048
done
expect_eq "kubeadm default: sa.key" "$(privkey_key "$pki/sa.key")" RSA-2048
expect_eq "kubeadm default: kube-root-ca.crt" "$(root_ca_key)" RSA-2048
expect_eq "kubeadm default: /openid/v1/jwks" "$(jwks_keys | sort -u | tr '\n' ' ')" "RSA-2048 "
info "kubeadm-config: $(kubectl -n kube-system get cm kubeadm-config -o jsonpath='{.data.ClusterConfiguration}' | grep -i encryptionAlgorithm || echo 'no encryptionAlgorithm')"
info "kubelet serving certificate: $(cert_key /var/lib/kubelet/pki/kubelet.crt)"

log "Secrets at rest, default settings"
expect_eq "kubeadm default: --encryption-provider-config in the API server manifest" \
	"$(grep -c -- '--encryption-provider-config' /etc/kubernetes/manifests/kube-apiserver.yaml)" 0
kubectl create secret generic e2e-plain --from-literal=k=v >/dev/null
expect_eq "kubeadm default: Secret in etcd" "$(etcd_secret e2e-plain)" plain

log "TLS, default settings"
expect_eq "kube-apiserver, OpenSSL's default groups" "$(tls_group 127.0.0.1:6443)" "$HYBRID"
expect_eq "kubelet, OpenSSL's default groups" "$(tls_group 127.0.0.1:10250)" "$HYBRID"
expect_eq "kube-controller-manager, OpenSSL's default groups" "$(tls_group 127.0.0.1:10257)" "$HYBRID"
expect_eq "kube-scheduler, OpenSSL's default groups" "$(tls_group 127.0.0.1:10259)" "$HYBRID"
info "etcd client port, OpenSSL's default groups: $(tls_group 127.0.0.1:2379)"

log "pqc-check, default settings"
json=$(pqc_scan)
pqc_print "$json"
expect_eq "pqc-check: PQC012 on kubeadm-config" "$(pqc_has "$json" PQC012 ConfigMap '^kubeadm-config$')" yes
expect_eq "pqc-check: PQC012 on kube-root-ca.crt" "$(pqc_has "$json" PQC012 ConfigMap '^kube-root-ca.crt$')" yes
expect_eq "pqc-check: PQC012 on the service account issuer keys" "$(pqc_has "$json" PQC012 ServiceAccountIssuerKeys '.*')" yes
expect_eq "pqc-check: PQC013 on the kube-apiserver mirror Pod" "$(pqc_has "$json" PQC013 Pod "^kube-apiserver-$node\$")" yes
expect_eq "pqc-check: no PQC009 on default settings" "$(pqc_has "$json" PQC009 '.*' '.*')" no
kubectl -n kube-system get cm kubeadm-config -o jsonpath='{.data.ClusterConfiguration}' >"$E2E_WORK/cluster-configuration.yaml"
json=$(pqc_scan -f "$E2E_WORK/cluster-configuration.yaml")
expect_eq "pqc-check -f ClusterConfiguration from kubeadm-config: PQC012" "$(pqc_has "$json" PQC012 ClusterConfiguration '.*')" yes

log "Kyverno platform policies, default settings"
install_kyverno kube-system
apply_policies -k "$E2E_ROOT/policy/kyverno/platform"
wait_policies_ready 180 || fail "platform policies not ready"
expect_eq "report: kubeadm-config" "$(wait_policy_result 180 ConfigMap kube-system kubeadm-config pqc-kubeadm-encryption-algorithm)" fail
expect_eq "report: kubelet-config" "$(wait_policy_result 180 ConfigMap kube-system kubelet-config pqc-kubelet-curve-preferences)" pass
expect_eq "report: kube-apiserver mirror Pod, encryption at rest" \
	"$(wait_policy_result 180 Pod kube-system "kube-apiserver-$node" pqc-kube-apiserver-encryption-at-rest)" fail
expect_eq "report: kube-apiserver mirror Pod, curves" \
	"$(wait_policy_result 180 Pod kube-system "kube-apiserver-$node" pqc-control-plane-curve-preferences)" pass

log "API server --tls-curve-preferences through ClusterConfiguration extraArgs"
apiserver_phase '  extraArgs:
    - name: tls-curve-preferences
      value: "23"' '--tls-curve-preferences=23'
expect_eq "kube-apiserver --tls-curve-preferences=23, hybrid only client" "$(tls_group 127.0.0.1:6443 "$HYBRID")" fail
expect_match "kube-apiserver --tls-curve-preferences=23, default client" "$(tls_group 127.0.0.1:6443)" "$P256"
expect_eventually "report: mirror Pod with --tls-curve-preferences=23" 180 fail \
	policy_result Pod kube-system "kube-apiserver-$node" pqc-control-plane-curve-preferences
json=$(pqc_scan)
expect_eq "pqc-check: PQC009 on the mirror Pod with --tls-curve-preferences=23" "$(pqc_has "$json" PQC009 Pod "^kube-apiserver-$node\$")" yes

apiserver_phase '  extraArgs:
    - name: tls-curve-preferences
      value: "4588,23"' '--tls-curve-preferences=4588,23'
expect_eq "kube-apiserver --tls-curve-preferences=4588,23, default client" "$(tls_group 127.0.0.1:6443)" "$HYBRID"
expect_eventually "report: mirror Pod with --tls-curve-preferences=4588,23" 180 pass \
	policy_result Pod kube-system "kube-apiserver-$node" pqc-control-plane-curve-preferences

log "Encryption at rest through ClusterConfiguration extraArgs and extraVolumes"
mkdir -p /etc/kubernetes/enc
cat >/etc/kubernetes/enc/encryption.yaml <<-EOF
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
apiserver_phase '  extraArgs:
    - name: encryption-provider-config
      value: /etc/kubernetes/enc/encryption.yaml
  extraVolumes:
    - name: enc
      hostPath: /etc/kubernetes/enc
      mountPath: /etc/kubernetes/enc
      readOnly: true
      pathType: DirectoryOrCreate' '--encryption-provider-config=/etc/kubernetes/enc/encryption.yaml'
kubectl create secret generic e2e-encrypted --from-literal=k=v >/dev/null
expect_eq "kubeadm with an EncryptionConfiguration: new Secret in etcd" "$(etcd_secret e2e-encrypted)" encrypted
expect_eq "kubeadm with an EncryptionConfiguration: old Secret in etcd until rewritten" "$(etcd_secret e2e-plain)" plain
expect_eventually "report: mirror Pod with --encryption-provider-config" 180 pass \
	policy_result Pod kube-system "kube-apiserver-$node" pqc-kube-apiserver-encryption-at-rest
json=$(pqc_scan)
expect_eq "pqc-check: no PQC013 with --encryption-provider-config" "$(pqc_has "$json" PQC013 Pod "^kube-apiserver-$node\$")" no
json=$(pqc_scan -f /etc/kubernetes/enc/encryption.yaml)
info "pqc-check -f EncryptionConfiguration (aescbc first):"
pqc_print "$json"

log "kubelet tlsCurvePreferences through the kubelet-config ConfigMap"
# set_kubelet_curves YAML_LIST edits kubelet-config, writes it to the node as kubeadm
# upgrade does, and restarts the kubelet.
set_kubelet_curves() {
	kubectl -n kube-system get cm kubelet-config -o yaml |
		yq ".data.kubelet |= (from_yaml | .tlsCurvePreferences = $1 | to_yaml)" | kubectl replace -f - >/dev/null ||
		fail "kubelet-config update"
	kubeadm upgrade node phase kubelet-config >/dev/null 2>&1 || fail "kubeadm upgrade node phase kubelet-config"
	systemctl restart kubelet
	sleep 15
}
set_kubelet_curves '[23]'
expect_eq "kubelet tlsCurvePreferences [23], hybrid only client" "$(tls_group 127.0.0.1:10250 "$HYBRID")" fail
expect_match "kubelet tlsCurvePreferences [23], default client" "$(tls_group 127.0.0.1:10250)" "$P256"
expect_eventually "report: kubelet-config with tlsCurvePreferences [23]" 180 fail \
	policy_result ConfigMap kube-system kubelet-config pqc-kubelet-curve-preferences
json=$(pqc_scan)
expect_eq "pqc-check: PQC009 on kubelet-config with tlsCurvePreferences [23]" "$(pqc_has "$json" PQC009 ConfigMap '^kubelet-config$')" yes
set_kubelet_curves '[4588, 23]'
expect_eq "kubelet tlsCurvePreferences [4588, 23], default client" "$(tls_group 127.0.0.1:10250)" "$HYBRID"
expect_eventually "report: kubelet-config with tlsCurvePreferences [4588, 23]" 180 pass \
	policy_result ConfigMap kube-system kubelet-config pqc-kubelet-curve-preferences

log "kubeadm $K8S_VERSION, encryptionAlgorithm ECDSA-P384"
kubeadm_reset
systemctl restart containerd
kubeadm_config ECDSA-P384
kubeadm_up
for c in ca.crt etcd/ca.crt front-proxy-ca.crt apiserver.crt apiserver-kubelet-client.crt etcd/server.crt front-proxy-client.crt; do
	expect_eq "kubeadm ECDSA-P384: $c" "$(cert_key "$pki/$c")" EC-P-384
done
expect_eq "kubeadm ECDSA-P384: sa.key" "$(privkey_key "$pki/sa.key")" EC-P-384
expect_eq "kubeadm ECDSA-P384: kube-root-ca.crt" "$(root_ca_key)" EC-P-384
expect_eq "kubeadm ECDSA-P384: /openid/v1/jwks" "$(jwks_keys | sort -u | tr '\n' ' ')" "EC-P-384 "
info "kubelet serving certificate: $(cert_key /var/lib/kubelet/pki/kubelet.crt)"
json=$(pqc_scan --profile strict)
pqc_print "$json"
expect_eq "pqc-check strict: no PQC012 on kubeadm-config" "$(pqc_has "$json" PQC012 ConfigMap '^kubeadm-config$')" no
expect_eq "pqc-check strict: no PQC012 on kube-root-ca.crt" "$(pqc_has "$json" PQC012 ConfigMap '^kube-root-ca.crt$')" no
expect_eq "pqc-check strict: no PQC012 on the issuer keys" "$(pqc_has "$json" PQC012 ServiceAccountIssuerKeys '.*')" no
install_kyverno kube-system
apply_policies -f "$E2E_ROOT/policy/kyverno/platform/strict/kubeadm-encryption-algorithm-ecdsa-p384-only.yaml" \
	-f "$E2E_ROOT/policy/kyverno/platform/kubeadm-encryption-algorithm.yaml"
wait_policies_ready 180 || fail "kubeadm policies not ready"
expect_eq "report: kubeadm-config with ECDSA-P384, strict policy" \
	"$(wait_policy_result 180 ConfigMap kube-system kubeadm-config pqc-kubeadm-encryption-algorithm-ecdsa-p384-only)" pass
expect_eq "report: kubeadm-config with ECDSA-P384, baseline policy" \
	"$(wait_policy_result 180 ConfigMap kube-system kubeadm-config pqc-kubeadm-encryption-algorithm)" pass
