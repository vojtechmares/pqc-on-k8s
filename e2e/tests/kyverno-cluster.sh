#!/usr/bin/env bash
# Runs the policies in a real Kyverno on K3s: every kustomization applies, every policy
# gets ready, every fixture of policy/tests/cases.yaml is admitted or denied as expected,
# Audit mode writes policy reports, and the enforce profiles deny what they should.
#
# cert-manager and Gateway API get their real CRDs, Traefik's come with K3s. The other
# kinds of the fixtures get stand-in CRDs with the same group, version, kind and plural,
# so their operators need not run.

source "$(dirname "$0")/../lib.sh"

teardown() { k3s_down; remove_tools; }

e2e_setup
install_kubectl
install_yq
install_helm

log "K3s $K3S_VERSION"
k3s_up
install_kyverno default

fixtures=$E2E_ROOT/policy/tests/fixtures
cases=$E2E_ROOT/policy/tests/cases.yaml

# --- Without the CRDs -----------------------------------------------------------

log "The default install on a cluster without cert-manager and Gateway API"
# An Ingress that exists before the policies. Kyverno 1.20's background scan reported such
# resources within seconds in some runs and not at all in others, even every minute, so its
# result is only logged. A change to the resource always produced the report.
kubectl create namespace pqc-test >/dev/null
kubectl apply -f "$fixtures/ingress-shim-rsa-2048.yaml" >/dev/null
if out=$(kubectl apply -k "$E2E_ROOT/policy/kyverno" 2>&1); then
	pass "kubectl apply -k policy/kyverno"
else
	fail "kubectl apply -k policy/kyverno: $out"
fi
if wait_policies_ready 120; then
	pass "the default policies are ready before cert-manager and Gateway API are installed"
else
	fail "the default policies are not ready before cert-manager and Gateway API are installed"
fi
info "background scan, Ingress created before the policy, after 120 s: $(wait_policy_result 120 Ingress pqc-test ingress-shim-rsa-2048 pqc-ingress-key-annotations)"
kubectl -n pqc-test annotate ingress ingress-shim-rsa-2048 pqc-on-k8s.dev/scan=1 --overwrite >/dev/null
expect_eq "report: Ingress created before the policy, after a change" \
	"$(wait_policy_result 60 Ingress pqc-test ingress-shim-rsa-2048 pqc-ingress-key-annotations)" fail
kubectl delete -f "$fixtures/ingress-shim-rsa-2048.yaml" >/dev/null
delete_policies

# --- CRDs -------------------------------------------------------------------------

log "CRDs: cert-manager $CERT_MANAGER_VERSION, Gateway API $GATEWAY_API_VERSION, stand-ins for the rest"
kubectl apply --server-side -f "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER_VERSION/cert-manager.crds.yaml" >/dev/null ||
	die "cert-manager CRDs"
# K3s installs the standard Gateway API CRDs with Helm, and their safe-upgrades admission
# policy refuses the experimental channel on top. No fixture needs an experimental kind.
kubectl apply --server-side --force-conflicts -f "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GATEWAY_API_VERSION/standard-install.yaml" >/dev/null ||
	die "Gateway API CRDs"

# The plurals that the operators' own CRDs use.
declare -A plural=(
	[HostRule]=hostrules [ApisixTls]=apisixtlses [CiliumNetworkPolicy]=ciliumnetworkpolicies
	[CiliumClusterwideNetworkPolicy]=ciliumclusterwidenetworkpolicies [TLSProfile]=tlsprofiles
	[Listener]=listeners [TCPIngress]=tcpingresses [Mesh]=meshes [ProxyDefaults]=proxydefaults
	[ServiceDefaults]=servicedefaults [FelixConfiguration]=felixconfigurations
	[IngressClassParams]=ingressclassparams [ClientTrafficPolicy]=clienttrafficpolicies
	[EnvoyProxy]=envoyproxies [LoadBalancerConfiguration]=loadbalancerconfigurations [Host]=hosts
	[TLSContext]=tlscontexts [Pomerium]=pomerium [VirtualServer]=virtualservers [Kafka]=kafkas
	[MeshTLS]=meshtlses [Gateway]=gateways [Cluster]=clusters [HTTPProxy]=httpproxies
	[RabbitmqCluster]=rabbitmqclusters [PeerAuthentication]=peerauthentications
	[Submariner]=submariners [RouteGroup]=routegroups
)
stubs=0
while read -r api kind ns; do
	[[ $api == */* ]] || continue
	group=${api%/*}
	version=${api#*/}
	if kubectl get --raw "/apis/$group/$version" 2>/dev/null | jq -e --arg k "$kind" '.resources[] | select(.kind == $k)' >/dev/null; then
		continue
	fi
	[[ -n ${plural[$kind]:-} ]] || die "no plural for $kind"
	scope=Namespaced
	[[ $ns == "-" ]] && scope=Cluster
	lower=$(tr '[:upper:]' '[:lower:]' <<<"$kind")
	kubectl apply -f - >/dev/null <<-EOF || die "stand-in CRD for $kind"
		apiVersion: apiextensions.k8s.io/v1
		kind: CustomResourceDefinition
		metadata:
		  name: ${plural[$kind]}.$group
		spec:
		  group: $group
		  scope: $scope
		  names: {kind: $kind, listKind: ${kind}List, plural: ${plural[$kind]}, singular: $lower}
		  versions:
		    - name: $version
		      served: true
		      storage: true
		      schema:
		        openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}
	EOF
	stubs=$((stubs + 1))
done < <(for f in "$fixtures"/*.yaml; do yq -r '[.apiVersion, .kind, (.metadata.namespace // "-")] | join(" ")' "$f"; done | sort -u)
kubectl wait --for=condition=Established crd --all --timeout=120s >/dev/null
info "$stubs stand-in CRDs"
for ns in $(for f in "$fixtures"/*.yaml; do yq -r '.metadata.namespace // ""' "$f"; done | sort -u); do
	kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
done
# Kyverno reads the new kinds from discovery.
kubectl -n kyverno rollout restart deploy >/dev/null
kubectl -n kyverno rollout status deploy --timeout=300s >/dev/null

# --- Every kustomization, every policy ---------------------------------------------

log "Every kustomization builds and the API server accepts it"
while IFS= read -r k; do
	dir=$(dirname "$k")
	rel=${dir#"$E2E_ROOT"/}
	if out=$(kubectl apply -k "$dir" --dry-run=server 2>&1); then
		pass "kubectl apply -k $rel --dry-run=server"
	else
		fail "kubectl apply -k $rel: $(tail -3 <<<"$out")"
	fi
done < <(find "$E2E_ROOT/policy/kyverno" -name kustomization.yaml | sort)

log "Every policy is ready, as installed from the repository"
for d in baseline strict no-effect controllers meshes platform cloud data gateways; do
	apply_policies -k "$E2E_ROOT/policy/kyverno/$d"
done
apply_policies -f "$E2E_ROOT/policy/kyverno/meshes/strict" -f "$E2E_ROOT/policy/kyverno/platform/strict"
count=$(kubectl get validatingpolicies.policies.kyverno.io --no-headers | wc -l)
# Kyverno reports on a policy only when its reports controller may read the matched
# resources. The kustomizations bring the ClusterRoles for that.
if wait_policies_ready 180; then pass "all $count policies are ready"; else fail "not every policy is ready"; fi
expect_eq "every policy has failurePolicy Ignore" \
	"$(kubectl get validatingpolicies.policies.kyverno.io -o json | jq -r '[.items[] | select(.spec.failurePolicy != "Ignore") | .metadata.name] | join(" ")')" ""
delete_policies

# --- Every fixture, admitted or denied ------------------------------------------------

# run_matrix PROFILE NAMESPACE_FILTER: with the profile's policies set to Deny, each fixture
# is created with --dry-run=server and the outcome compared with cases.yaml. The filter is
# "outside" (fixtures outside kube-system) or "kube-system".
run_matrix() {
	local profile=$1 filter=$2 f checked=0 bad=0 file want_b want_s want got ns
	for f in $(kyverno_policies "$profile"); do
		yq '.spec.validationActions = ["Deny"]' "$f" | kubectl apply -f - >/dev/null || fail "apply $f"
	done
	wait_policies_ready 180 || fail "$profile policies not ready"
	while IFS=$'\t' read -r file want_b want_s; do
		ns=$(yq -r '.metadata.namespace // ""' "$E2E_ROOT/policy/tests/$file")
		if [[ $filter == kube-system ]]; then [[ $ns == kube-system ]] || continue; else [[ $ns == kube-system ]] && continue; fi
		want=$want_b
		[[ $profile == strict ]] && want=$want_s
		got=$(dry_run "$E2E_ROOT/policy/tests/$file")
		checked=$((checked + 1))
		if [[ $got != "$want" ]]; then
			bad=$((bad + 1))
			fail "admission $file ($profile): got $got, want $want"
		fi
	done < <(yq -r '.cases[] | [.file, .baseline, .strict] | @tsv' "$cases")
	[[ $bad -eq 0 ]] && pass "admission ($profile, $filter): $checked fixtures match cases.yaml"
	delete_policies
}

log "Admission of every fixture outside kube-system, Kyverno's default settings"
run_matrix baseline outside
run_matrix strict outside

log "Fixtures in kube-system, Kyverno's default settings"
# Kyverno's chart leaves kube-system out of its webhooks and resource filters, so the
# policies never see the kubeadm, kubelet, k0s and kube-apiserver objects there.
for f in $(kyverno_policies baseline); do
	yq '.spec.validationActions = ["Deny"]' "$f" | kubectl apply -f - >/dev/null
done
wait_policies_ready 180 >/dev/null
for file in kubeadm-config-default.yaml kube-apiserver-no-encryption.yaml k0s-worker-config-classical-curves.yaml; do
	expect_eq "default Kyverno skips kube-system at admission: $file" "$(dry_run "$fixtures/$file")" pass
done
delete_policies
# The background scan skips the resource filters by default, so it may still report there.
# It is not reliable (see the first section), so the result is only logged.
kubectl apply -f "$fixtures/kubeadm-config-default.yaml" >/dev/null
apply_policies -f "$E2E_ROOT/policy/kyverno/platform/kubeadm-encryption-algorithm.yaml"
info "default Kyverno, background scan, kubeadm-config in kube-system after 240 s: $(wait_policy_result 240 ConfigMap kube-system kubeadm-config pqc-kubeadm-encryption-algorithm)"
kubectl delete -f "$fixtures/kubeadm-config-default.yaml" >/dev/null
delete_policies

log "Fixtures in kube-system, Kyverno with kube-system included"
install_kyverno kube-system
run_matrix baseline kube-system
run_matrix strict kube-system

# --- Audit mode, policy reports -----------------------------------------------------

log "Audit mode writes policy reports"
apply_policies -k "$E2E_ROOT/policy/kyverno"
apply_policies -f "$E2E_ROOT/policy/kyverno/platform/kubeadm-encryption-algorithm.yaml"
wait_policies_ready 120 || fail "baseline Audit policies not ready"
kubectl apply -f "$fixtures/cert-rsa-2048.yaml" -f "$fixtures/cert-ecdsa-384.yaml" \
	-f "$fixtures/httproute-cert-annotation.yaml" -f "$fixtures/kubeadm-config-default.yaml" >/dev/null
expect_eq "report: Certificate cert-rsa-2048" \
	"$(wait_policy_result 120 Certificate pqc-test cert-rsa-2048 pqc-certificate-rsa-min-size)" fail
expect_eq "report: Certificate cert-ecdsa-384" \
	"$(wait_policy_result 120 Certificate pqc-test cert-ecdsa-384 pqc-certificate-rsa-min-size)" pass
expect_eq "report: HTTPRoute with cert-manager annotations" \
	"$(wait_policy_result 120 HTTPRoute pqc-test httproute-cert-annotation pqc-httproute-annotations-no-effect)" fail
expect_eq "report: kubeadm-config in kube-system" \
	"$(wait_policy_result 120 ConfigMap kube-system kubeadm-config pqc-kubeadm-encryption-algorithm)" fail
kubectl delete -f "$fixtures/cert-rsa-2048.yaml" -f "$fixtures/cert-ecdsa-384.yaml" -f "$fixtures/httproute-cert-annotation.yaml" \
	-f "$fixtures/kubeadm-config-default.yaml" >/dev/null
delete_policies

# --- Enforce profiles -------------------------------------------------------------------

log "Enforce profiles deny weak keys and keep the no-effect policies in Audit"
apply_policies -k "$E2E_ROOT/policy/kyverno/profiles/baseline-enforce"
wait_policies_ready 120 || fail "baseline-enforce not ready"
expect_eq "baseline-enforce: cert-rsa-2048" "$(dry_run "$fixtures/cert-rsa-2048.yaml")" fail
expect_eq "baseline-enforce: cert-rsa-4096" "$(dry_run "$fixtures/cert-rsa-4096.yaml")" pass
expect_eq "baseline-enforce: ingress-shim-no-key-annotations" "$(dry_run "$fixtures/ingress-shim-no-key-annotations.yaml")" fail
expect_eq "baseline-enforce: gateway-shim-rsa-2048" "$(dry_run "$fixtures/gateway-shim-rsa-2048.yaml")" fail
expect_eq "baseline-enforce: httproute-cert-annotation stays Audit" "$(dry_run "$fixtures/httproute-cert-annotation.yaml")" pass
delete_policies
apply_policies -k "$E2E_ROOT/policy/kyverno/profiles/strict-enforce"
wait_policies_ready 120 || fail "strict-enforce not ready"
expect_eq "strict-enforce: cert-rsa-4096" "$(dry_run "$fixtures/cert-rsa-4096.yaml")" fail
expect_eq "strict-enforce: cert-ecdsa-384" "$(dry_run "$fixtures/cert-ecdsa-384.yaml")" pass
expect_eq "strict-enforce: pod-certificate-ecdsa-256" "$(dry_run "$fixtures/pod-certificate-ecdsa-256.yaml")" fail
expect_eq "strict-enforce: pod-certificate-ecdsa-384" "$(dry_run "$fixtures/pod-certificate-ecdsa-384.yaml")" pass
delete_policies
