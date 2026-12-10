#!/usr/bin/env bash
# Shared helpers for the end-to-end tests in e2e/tests. Sourced on the test host, as root.
# The tests install a cluster, check it, and remove everything again on exit.

set -uo pipefail

E2E_ROOT=${E2E_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
E2E_BASE=${E2E_BASE:-/opt/pqc-e2e}
E2E_TOOLS=$E2E_BASE/bin
E2E_WORK=$E2E_BASE/work
PQC_CHECK=${PQC_CHECK:-$E2E_ROOT/bin/pqc-check}
export PATH="$E2E_TOOLS:$PATH"

# Versions under test. Override any of them from the environment.
K8S_VERSION=${K8S_VERSION:-v1.37.3}
K3S_VERSION=${K3S_VERSION:-v1.37.3+k3s1}
RKE2_VERSION=${RKE2_VERSION:-v1.37.3+rke2r1}
K0S_VERSION=${K0S_VERSION:-v1.37.3+k0s.0}
KYVERNO_VERSION=${KYVERNO_VERSION:-v1.20.0}
KYVERNO_CHART_VERSION=${KYVERNO_CHART_VERSION:-3.10.0}
CERT_MANAGER_VERSION=${CERT_MANAGER_VERSION:-v1.21.3}
GATEWAY_API_VERSION=${GATEWAY_API_VERSION:-v1.7.0}
ENVOY_GATEWAY_VERSION=${ENVOY_GATEWAY_VERSION:-v1.10.0}
TRAEFIK_LATEST=${TRAEFIK_LATEST:-v3.8.1}
HELM_VERSION=${HELM_VERSION:-v4.3.3}
FLANNEL_VERSION=${FLANNEL_VERSION:-v0.28.11}

# The hybrid post-quantum group that Go offers by default from Go 1.24.
# shellcheck disable=SC2034 # used by the tests that source this file
HYBRID=X25519MLKEM768
# How OpenSSL names the classical group 23 (CurveP256 in Go).
# shellcheck disable=SC2034
P256='^(secp256r1|P-256|prime256v1)$'

# --- Results ------------------------------------------------------------------

E2E_PASS=0
E2E_FAIL=0
E2E_FAILS=()

log() { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
pass() { E2E_PASS=$((E2E_PASS + 1)); printf 'PASS %s\n' "$*"; }
fail() { E2E_FAIL=$((E2E_FAIL + 1)); E2E_FAILS+=("$*"); printf 'FAIL %s\n' "$*"; }
die() { printf 'ERROR %s\n' "$*" >&2; exit 2; }

# expect_eq NAME GOT WANT
expect_eq() {
	if [[ "$2" == "$3" ]]; then pass "$1: $2"; else fail "$1: got '$2', want '$3'"; fi
}

# expect_ne NAME GOT UNWANTED
expect_ne() {
	if [[ "$2" != "$3" ]]; then pass "$1: $2"; else fail "$1: got '$2'"; fi
}

# expect_match NAME GOT REGEX
expect_match() {
	if [[ "$2" =~ $3 ]]; then pass "$1: $2"; else fail "$1: got '$2', want a match for /$3/"; fi
}

# expect_ok NAME COMMAND... passes when the command exits 0.
expect_ok() {
	local name=$1
	shift
	if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name: '$*' failed"; fi
}

summary() {
	printf '\n== Summary: %d passed, %d failed\n' "$E2E_PASS" "$E2E_FAIL"
	local f
	for f in "${E2E_FAILS[@]}"; do printf '   FAIL %s\n' "$f"; done
	[[ $E2E_FAIL -eq 0 ]]
}

# expect_eventually NAME SECONDS WANT COMMAND... runs the command every 5 seconds until
# it prints WANT, for controllers that pick up a change with a delay.
expect_eventually() {
	local name=$1 deadline=$((SECONDS + $2)) want=$3 got
	shift 3
	while :; do
		got=$("$@" 2>/dev/null)
		[[ $got == "$want" || $SECONDS -ge $deadline ]] && break
		sleep 5
	done
	expect_eq "$name" "$got" "$want"
}

# retry SECONDS COMMAND... runs the command every 3 seconds until it succeeds.
retry() {
	local deadline=$((SECONDS + $1))
	shift
	until "$@" >/dev/null 2>&1; do
		[[ $SECONDS -ge $deadline ]] && return 1
		sleep 3
	done
}

# --- Tools --------------------------------------------------------------------

e2e_setup() {
	mkdir -p "$E2E_TOOLS" "$E2E_WORK"
	if ! command -v jq >/dev/null; then
		curl -fsSLo "$E2E_TOOLS/jq" https://github.com/jqlang/jq/releases/latest/download/jq-linux-amd64 || die "jq download failed"
		chmod +x "$E2E_TOOLS/jq"
	fi
	[[ -x $PQC_CHECK ]] || die "pqc-check binary missing at $PQC_CHECK, run e2e/run.sh"
}

install_kubectl() {
	[[ -x $E2E_TOOLS/kubectl ]] && return
	curl -fsSLo "$E2E_TOOLS/kubectl" "https://dl.k8s.io/release/$K8S_VERSION/bin/linux/amd64/kubectl"
	chmod +x "$E2E_TOOLS/kubectl"
}

install_helm() {
	[[ -x $E2E_TOOLS/helm ]] && return
	curl -fsSL "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz" | tar -xz -C "$E2E_TOOLS" --strip-components=1 linux-amd64/helm
}

install_yq() {
	[[ -x $E2E_TOOLS/yq ]] && return
	curl -fsSLo "$E2E_TOOLS/yq" https://github.com/mikefarah/yq/releases/latest/download/yq_linux_amd64
	chmod +x "$E2E_TOOLS/yq"
}

# --- TLS ----------------------------------------------------------------------

# tls_group HOST:PORT [GROUPS] [openssl args...] prints the group the server picked in a
# TLS 1.3 handshake, "TLSv1.2" for a TLS 1.2 handshake, or "fail". OpenSSL 3.5 names a
# hybrid group in "Negotiated TLS1.3 group:" and a classical one only in "Peer Temp Key:",
# as "X25519" or "ECDH, prime256v1"; the curve name is printed then.
tls_group() {
	local target=$1 groups=${2:-}
	shift $(($# < 2 ? $# : 2))
	local args=(-connect "$target")
	[[ -n $groups ]] && args+=(-groups "$groups")
	local out g
	out=$(timeout 15 openssl s_client "${args[@]}" "$@" </dev/null 2>&1)
	if ! grep -q 'Cipher is ' <<<"$out" || grep -q 'Cipher is (NONE)' <<<"$out"; then
		echo "fail"
		return
	fi
	if grep -q '^Protocol: TLSv1.2' <<<"$out"; then
		echo "TLSv1.2"
		return
	fi
	g=$(sed -n 's/^Negotiated TLS1.3 group: //p' <<<"$out" | head -1)
	if [[ -n $g && $g != "<NULL>" ]]; then
		echo "$g"
		return
	fi
	g=$(sed -n 's/^Peer Temp Key: //p' <<<"$out" | head -1)
	case $g in
	ECDH,*) g=${g#ECDH, } && echo "${g%%,*}" ;;
	?*) echo "${g%%,*}" ;;
	*) echo "unknown" ;;
	esac
}

# tls_accepts HOST:PORT [openssl args...] prints "ok" when a handshake succeeds, else "fail".
tls_accepts() {
	local target=$1 out
	shift
	out=$(timeout 15 openssl s_client -connect "$target" "$@" </dev/null 2>&1)
	if grep -q 'Cipher is ' <<<"$out" && ! grep -q 'Cipher is (NONE)' <<<"$out"; then echo ok; else echo fail; fi
}

# --- Keys ---------------------------------------------------------------------

# key_desc reads `openssl x509 -text` or `openssl pkey -text` on stdin and prints
# RSA-<bits>, EC-P-<bits> or ED25519.
key_desc() {
	local t
	t=$(cat)
	if grep -q 'ASN1 OID' <<<"$t"; then
		local curve
		curve=$(sed -n 's/.*NIST CURVE: //p' <<<"$t" | head -1)
		[[ -z $curve ]] && curve=$(sed -n 's/.*ASN1 OID: //p' <<<"$t" | head -1)
		echo "EC-$curve"
	elif grep -qi 'ED25519' <<<"$t"; then
		echo "ED25519"
	elif grep -qE '\(([0-9]+) bit' <<<"$t"; then
		echo "RSA-$(grep -oE '\(([0-9]+) bit' <<<"$t" | head -1 | tr -dc '0-9')"
	else
		echo "unknown"
	fi
}

# cert_key FILE prints the key type of the first certificate in a PEM file.
cert_key() { openssl x509 -noout -text -in "$1" 2>/dev/null | key_desc; }

# privkey_key FILE prints the key type of a PEM private key.
privkey_key() { openssl pkey -noout -text -in "$1" 2>/dev/null | key_desc; }

# pubkey_key FILE prints the key type of a PEM public key.
pubkey_key() { openssl pkey -pubin -noout -text -in "$1" 2>/dev/null | key_desc; }

# root_ca_key prints the key type of the CA in kube-system/kube-root-ca.crt.
root_ca_key() {
	kubectl -n kube-system get configmap kube-root-ca.crt -o jsonpath='{.data.ca\.crt}' >"$E2E_WORK/root-ca.crt"
	cert_key "$E2E_WORK/root-ca.crt"
}

# jwks_keys prints one line per service account issuer key: RSA-<bits> or EC-<crv>.
jwks_keys() {
	kubectl get --raw /openid/v1/jwks | jq -r '.keys[] |
		if .kty == "RSA" then "RSA-\(((.n | length) * 3 / 4 | floor) * 8)" else "\(.kty)-\(.crv)" end'
}

# --- Kubernetes ---------------------------------------------------------------

wait_nodes_ready() {
	retry "${1:-300}" bash -c 'kubectl get nodes --no-headers 2>/dev/null | grep -q " Ready"' ||
		die "node not Ready"
}

# wait_kube_system waits until every pod in kube-system that has not finished is Ready.
wait_kube_system() {
	retry "${1:-300}" kubectl -n kube-system wait --for=condition=Ready pods --all \
		--field-selector=status.phase!=Succeeded,status.phase!=Failed --timeout=10s ||
		{ kubectl -n kube-system get pods; die "kube-system pods not ready"; }
}

# --- Kyverno ------------------------------------------------------------------

# install_kyverno [default|kube-system] installs Kyverno with the chart's defaults, which
# leave kube-system out of the webhooks and the resource filters, or with kube-system in,
# which the platform policies need: they check ConfigMaps and static Pods there.
# The background scan runs every minute instead of every hour, so that the tests see the
# reports on resources that existed before a policy.
install_kyverno() {
	local mode=${1:-default}
	install_helm
	helm repo add kyverno https://kyverno.github.io/kyverno/ --force-update >/dev/null
	local values=$E2E_WORK/kyverno-values.yaml
	if [[ $mode == kube-system ]]; then
		cat >"$values" <<-'EOF'
			config:
			  resourceFiltersExcludeNamespaces: [kube-system]
			  webhooks:
			    namespaceSelector:
			      matchExpressions: []
		EOF
	else
		echo '{}' >"$values"
	fi
	helm upgrade --install kyverno kyverno/kyverno --version "$KYVERNO_CHART_VERSION" \
		-n kyverno --create-namespace --wait --timeout 10m -f "$values" \
		--set admissionController.replicas=1 --set backgroundController.replicas=1 \
		--set cleanupController.replicas=1 --set reportsController.replicas=1 \
		--set features.backgroundScan.backgroundScanInterval=1m >/dev/null ||
		die "Kyverno install failed"
	kubectl -n kyverno rollout status deploy --timeout=300s >/dev/null
	local v
	v=$(kubectl -n kyverno get deploy kyverno-admission-controller -o jsonpath='{.spec.template.spec.containers[0].image}')
	info "Kyverno $mode: $v"
}

# kyverno_policies PROFILE prints the policy files of a profile, as the cel-go checks pick
# them: baseline takes every policy outside strict/, strict takes the strict/ policies and
# the others that are not key policies.
kyverno_policies() {
	local profile=$1 f rel is_strict enforceable
	while IFS= read -r f; do
		[[ $(yq -r '.kind' "$f" | head -1) == ValidatingPolicy ]] || continue
		rel=${f#"$E2E_ROOT"/policy/kyverno/}
		is_strict=no
		[[ $rel == strict/* || $rel == */strict/* ]] && is_strict=yes
		enforceable=$(yq -r '.metadata.labels["pqc-on-k8s.dev/enforceable"] // ""' "$f")
		if [[ $profile == baseline && $is_strict == no ]] ||
			[[ $profile == strict && ($is_strict == yes || $enforceable != true) ]]; then
			echo "$f"
		fi
	done < <(find "$E2E_ROOT/policy/kyverno" -name '*.yaml' ! -name kustomization.yaml | sort)
}

# apply_policies KUBECTL_APPLY_ARGS... applies policies, retrying while Kyverno's own policy
# webhook is not serving yet, which happens right after Kyverno is installed or restarted.
apply_policies() {
	local out deadline=$((SECONDS + 120))
	until out=$(kubectl apply "$@" 2>&1); do
		if [[ $SECONDS -ge $deadline ]]; then
			fail "kubectl apply $*: $(tail -2 <<<"$out")"
			return 1
		fi
		sleep 5
	done
}

delete_policies() {
	kubectl delete validatingpolicies.policies.kyverno.io --all --wait >/dev/null 2>&1
	sleep 10
}

# dry_run FILE creates the resource with --dry-run=server and prints pass, fail when a
# pqc policy denied it, or error and the message.
dry_run() {
	local out
	if out=$(kubectl create --dry-run=server -f "$1" 2>&1); then
		echo pass
	elif grep -q 'denied the request' <<<"$out" && grep -q 'pqc-' <<<"$out"; then
		echo fail
	else
		echo "error: $(tr '\n' ' ' <<<"$out" | cut -c1-200)"
	fi
}

# wait_policies_ready [SECONDS] waits until every ValidatingPolicy is ready, and lists
# the ones that are not.
wait_policies_ready() {
	if retry "${1:-180}" bash -c '
		kubectl get validatingpolicies.policies.kyverno.io -o json |
		jq -e "(.items | length > 0) and ([.items[] | select(.status.conditionStatus.ready != true)] | length == 0)"'; then
		return 0
	fi
	if [[ $(kubectl get validatingpolicies.policies.kyverno.io --no-headers 2>/dev/null | wc -l) -eq 0 ]]; then
		info "no ValidatingPolicy in the cluster"
		return 1
	fi
	kubectl get validatingpolicies.policies.kyverno.io -o json | jq -r '.items[] |
		select(.status.conditionStatus.ready != true) |
		"   not ready: \(.metadata.name): \([.status.conditionStatus.conditions[]? | select(.status != "True") | .message] | join("; "))"'
	return 1
}

# policy_result KIND NAMESPACE NAME POLICY prints the result in the policy report of
# a resource (pass, fail, warn, error, skip) or "none". Use "-" as the namespace of
# a cluster scoped resource.
policy_result() {
	local kind=$1 ns=$2 name=$3 policy=$4 json
	if [[ $ns == "-" ]]; then
		json=$(kubectl get clusterpolicyreports.wgpolicyk8s.io -o json 2>/dev/null)
	else
		json=$(kubectl -n "$ns" get policyreports.wgpolicyk8s.io -o json 2>/dev/null)
	fi
	[[ -z $json ]] && json='{"items":[]}'
	jq -r --arg k "$kind" --arg n "$name" --arg p "$policy" '
		[.items[] | select(.scope.kind == $k and .scope.name == $n) | .results[]? |
			select(.policy == $p) | .result] | if length == 0 then "none" else unique | join(",") end' <<<"$json"
}

# wait_policy_result SECONDS KIND NAMESPACE NAME POLICY waits for a report entry.
wait_policy_result() {
	local secs=$1
	shift
	local deadline=$((SECONDS + secs)) r
	while :; do
		r=$(policy_result "$@")
		if [[ $r != none || $SECONDS -ge $deadline ]]; then
			echo "$r"
			return
		fi
		sleep 5
	done
}

# --- pqc-check ----------------------------------------------------------------

# pqc_scan [args...] runs pqc-check against the current KUBECONFIG and prints JSON.
pqc_scan() { "$PQC_CHECK" -o json --min-severity info --fail-on none "$@"; }

# pqc_has JSON RULE KIND_REGEX NAME_REGEX [MESSAGE_REGEX] prints "yes" or "no". Objects read
# from files can have no name, so use '.*' to match any name.
pqc_has() {
	jq -r --arg r "$2" --arg k "^($3)\$" --arg n "$4" --arg m "${5:-.*}" '
		[.findings[]? | select(.ruleId == $r and (.kind | test($k)) and ((.name // "") | test($n)) and (.message | test($m)))] |
		if length > 0 then "yes" else "no" end' <<<"$1"
}

pqc_print() {
	jq -r '.findings[]? | "   \(.ruleId) \(.severity) \(.kind) \(.namespace // "")/\(.name): \(.message[0:150])"' <<<"$1"
}

# --- Host ---------------------------------------------------------------------

# host_net_cleanup removes what CNI plugins and kube-proxy leave in the network stack:
# nftables and iptables-legacy rules, policy routing rules and their tables, bridges,
# tunnels and veth pairs. The host is disposable and had no rules of its own.
host_net_cleanup() {
	nft flush ruleset 2>/dev/null
	local cmd t
	for cmd in iptables-legacy ip6tables-legacy; do
		command -v "$cmd" >/dev/null || continue
		for t in filter nat mangle raw; do
			"$cmd" -t "$t" -F 2>/dev/null
			"$cmd" -t "$t" -X 2>/dev/null
		done
	done
	local prio table
	while read -r prio table; do
		ip rule del priority "$prio" 2>/dev/null
		case $table in
		"" | main | local | default | 253 | 254 | 255) ;;
		*) ip route flush table "$table" 2>/dev/null ;;
		esac
	done < <(ip rule show | awk -F'[: \t]+' '$1 !~ /^(0|32766|32767)$/ {t=""; for (i=1;i<=NF;i++) if ($i=="lookup") t=$(i+1); print $1, t}')
	local link
	for link in $(ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1); do
		case $link in
		cni0 | flannel.* | kube-bridge | kube-dummy-if | kube-ipvs0 | vxlan.calico | tunl0 | cilium_* | veth*) ip link delete "$link" 2>/dev/null ;;
		esac
	done
	command -v ipset >/dev/null && ipset destroy 2>/dev/null
	rm -rf /etc/cni /var/lib/cni /run/flannel
	return 0
}

# assert_host_clean fails when a cluster, its files, its listeners or its network
# rules are left over.
assert_host_clean() {
	local left=()
	local p
	for p in k3s rke2 k0s kubelet kube-apiserver etcd containerd-shim; do
		pgrep -x "$p" >/dev/null 2>&1 && left+=("process $p")
	done
	for p in /var/lib/rancher /etc/rancher /var/lib/k0s /etc/k0s /etc/kubernetes /var/lib/kubelet /var/lib/etcd /etc/cni/net.d /var/lib/cni; do
		[[ -e $p ]] && left+=("path $p")
	done
	if grep -qE ':(6443|10250|2379) ' <<<"$(ss -ltn)"; then left+=("listener on 6443, 10250 or 2379"); fi
	if [[ -n $(nft list ruleset 2>/dev/null) ]]; then left+=("nftables rules"); fi
	if command -v iptables-legacy >/dev/null && grep -q 'KUBE-\|CNI-\|FLANNEL' <<<"$(iptables-legacy -S 2>/dev/null; iptables-legacy -t nat -S 2>/dev/null)"; then
		left+=("iptables-legacy rules")
	fi
	if [[ $(ip rule show | wc -l) -ne 3 ]]; then left+=("ip rules"); fi
	if grep -qE '(cni0|flannel|kube-bridge|kube-dummy-if|vxlan.calico|veth)' <<<"$(ip -o link show)"; then left+=("CNI links"); fi
	if [[ ${#left[@]} -eq 0 ]]; then
		pass "host is clean"
	else
		fail "host not clean: ${left[*]}"
	fi
}

remove_tools() { rm -rf "$E2E_BASE"; }

# e2e_finish is the EXIT trap of every test: it calls the test's teardown function,
# unless E2E_KEEP is set, checks that the host is clean and prints the summary.
e2e_finish() {
	local rc=$?
	trap - EXIT
	if [[ -z ${E2E_KEEP:-} ]]; then
		log "Teardown"
		teardown >/dev/null 2>&1
		assert_host_clean
	else
		log "E2E_KEEP is set, the cluster stays"
	fi
	summary || rc=1
	exit "$rc"
}
trap e2e_finish EXIT

# --- K3s ----------------------------------------------------------------------

# k3s_up [server args...] installs K3s as a single server and waits for it.
k3s_up() {
	curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="$K3S_VERSION" sh -s - server "$@" >/dev/null ||
		die "K3s install failed"
	export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
	retry 120 kubectl get nodes || die "K3s API not reachable"
	wait_nodes_ready
	wait_kube_system
}

k3s_down() {
	[[ -x /usr/local/bin/k3s-uninstall.sh ]] && /usr/local/bin/k3s-uninstall.sh >/dev/null 2>&1
	# The uninstall script keeps the node password in /etc/rancher/node.
	rm -rf /etc/rancher /var/lib/rancher
	host_net_cleanup
}
