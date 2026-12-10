#!/usr/bin/env bash
# Ingress and Gateway API on K3s, with real controllers: cert-manager's ingress-shim and
# gateway-shim create Certificates with the keys the annotations ask for (RSA 2048 without
# them), cert-manager ignores the annotations on an HTTPRoute, Traefik and Envoy Gateway
# negotiate X25519MLKEM768, their TLS settings change that as the gateways policies assume,
# and Kyverno reports each case.
#
# There is no load balancer: K3s runs without ServiceLB, and the controllers are reached
# through their ClusterIP from the node.

source "$(dirname "$0")/../lib.sh"

teardown() { k3s_down; remove_tools; }

e2e_setup
install_kubectl
install_yq
install_helm

log "K3s $K3S_VERSION without ServiceLB"
k3s_up --disable servicelb

log "Gateway API $GATEWAY_API_VERSION, cert-manager $CERT_MANAGER_VERSION, Kyverno"
kubectl apply --server-side --force-conflicts -f "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GATEWAY_API_VERSION/standard-install.yaml" >/dev/null ||
	die "Gateway API CRDs"
cat >"$E2E_WORK/cert-manager.yaml" <<-'EOF'
	crds:
	  enabled: true
	config:
	  apiVersion: controller.config.cert-manager.io/v1alpha1
	  kind: ControllerConfiguration
	  enableGatewayAPI: true
	ingressShim:
	  defaultIssuerName: selfsigned
	  defaultIssuerKind: ClusterIssuer
EOF
helm repo add jetstack https://charts.jetstack.io --force-update >/dev/null
helm upgrade --install cert-manager jetstack/cert-manager --version "$CERT_MANAGER_VERSION" \
	-n cert-manager --create-namespace -f "$E2E_WORK/cert-manager.yaml" --wait --timeout 10m >/dev/null ||
	die "cert-manager install failed"
install_kyverno default
apply_policies -k "$E2E_ROOT/policy/kyverno"
apply_policies -k "$E2E_ROOT/policy/kyverno/gateways"
wait_policies_ready 180 || fail "policies not ready"

kubectl create namespace e2e >/dev/null
kubectl apply -f - >/dev/null <<-'EOF'
	apiVersion: cert-manager.io/v1
	kind: ClusterIssuer
	metadata:
	  name: selfsigned
	spec:
	  selfSigned: {}
	---
	apiVersion: apps/v1
	kind: Deployment
	metadata:
	  name: whoami
	  namespace: e2e
	spec:
	  selector:
	    matchLabels: {app: whoami}
	  template:
	    metadata:
	      labels: {app: whoami}
	    spec:
	      containers:
	        - name: whoami
	          image: traefik/whoami:v1.11.0
	          ports: [{containerPort: 80}]
	---
	apiVersion: v1
	kind: Service
	metadata:
	  name: whoami
	  namespace: e2e
	spec:
	  selector: {app: whoami}
	  ports: [{port: 80}]
EOF
kubectl wait --for=condition=Ready clusterissuer/selfsigned --timeout=60s >/dev/null

# secret_key NAME prints the key type of the certificate in Secret e2e/NAME.
secret_key() {
	kubectl -n e2e get secret "$1" -o jsonpath='{.data.tls\.crt}' | base64 -d >"$E2E_WORK/$1.crt" 2>/dev/null
	cert_key "$E2E_WORK/$1.crt"
}

# cert_private_key NAME prints spec.privateKey of Certificate e2e/NAME, "unset" if absent.
cert_private_key() {
	kubectl -n e2e get certificate "$1" -o json | jq -r '.spec.privateKey // {} |
		if . == {} then "unset" else "\(.algorithm // "-")/\(.size // "-")" end'
}

wait_cert() { kubectl -n e2e wait --for=condition=Ready "certificate/$1" --timeout=180s >/dev/null; }

# --- cert-manager ingress-shim ----------------------------------------------------------

# ingress NAME HOST [ANNOTATION...] creates a Traefik Ingress with TLS from cert-manager.
ingress() {
	local name=$1 host=$2 a annotations=""
	shift 2
	for a in "$@"; do annotations+="    $a"$'\n'; done
	kubectl apply -f - >/dev/null <<-EOF
		apiVersion: networking.k8s.io/v1
		kind: Ingress
		metadata:
		  name: $name
		  namespace: e2e
		  annotations:
		$annotations
		spec:
		  ingressClassName: traefik
		  tls:
		    - hosts: [$host]
		      secretName: $name-tls
		  rules:
		    - host: $host
		      http:
		        paths:
		          - path: /
		            pathType: Prefix
		            backend:
		              service: {name: whoami, port: {number: 80}}
	EOF
}

log "cert-manager ingress-shim"
ingress ing-ecdsa ecdsa.example.test 'cert-manager.io/cluster-issuer: selfsigned' \
	'cert-manager.io/private-key-algorithm: ECDSA' 'cert-manager.io/private-key-size: "384"'
ingress ing-default default.example.test 'cert-manager.io/cluster-issuer: selfsigned'
ingress ing-acme acme.example.test 'kubernetes.io/tls-acme: "true"'
for c in ing-ecdsa-tls ing-default-tls ing-acme-tls; do wait_cert "$c" || fail "Certificate $c not Ready"; done
expect_eq "ingress-shim, ECDSA 384 annotations: Certificate privateKey" "$(cert_private_key ing-ecdsa-tls)" "ECDSA/384"
expect_eq "ingress-shim, ECDSA 384 annotations: issued key" "$(secret_key ing-ecdsa-tls)" "EC-P-384"
expect_eq "ingress-shim, no key annotations: Certificate privateKey" "$(cert_private_key ing-default-tls)" "unset"
expect_eq "ingress-shim, no key annotations: issued key" "$(secret_key ing-default-tls)" "RSA-2048"
expect_eq "ingress-shim, tls-acme with a default issuer: issued key" "$(secret_key ing-acme-tls)" "RSA-2048"
expect_eq "report: Ingress with ECDSA 384 annotations" "$(wait_policy_result 120 Ingress e2e ing-ecdsa pqc-ingress-key-annotations)" pass
expect_eq "report: Ingress without key annotations" "$(wait_policy_result 120 Ingress e2e ing-default pqc-ingress-key-annotations)" fail
expect_eq "report: Ingress with tls-acme" "$(wait_policy_result 120 Ingress e2e ing-acme pqc-ingress-key-annotations)" fail
expect_eq "report: Certificate from the ECDSA Ingress" "$(wait_policy_result 120 Certificate e2e ing-ecdsa-tls pqc-certificate-rsa-min-size)" pass
expect_eq "report: Certificate from the plain Ingress" "$(wait_policy_result 120 Certificate e2e ing-default-tls pqc-certificate-rsa-min-size)" fail

# --- Traefik ---------------------------------------------------------------------------

log "Traefik: hybrid key exchange and TLSOption"
traefik_image=$(kubectl -n kube-system get deploy traefik -o jsonpath='{.spec.template.spec.containers[0].image}')
info "Traefik image: $traefik_image"
traefik=$(kubectl -n kube-system get svc traefik -o jsonpath='{.spec.clusterIP}'):443
host=ecdsa.example.test
expect_eventually "Traefik, default settings, OpenSSL's default groups" 60 "$HYBRID" tls_group "$traefik" "" -servername "$host"
expect_eq "Traefik, default settings, hybrid only client" "$(tls_group "$traefik" "$HYBRID" -servername "$host")" "$HYBRID"
expect_eq "Traefik, default settings, SecP256r1MLKEM768 only client" "$(tls_group "$traefik" SecP256r1MLKEM768 -servername "$host")" SecP256r1MLKEM768
expect_eq "Traefik, default settings, X25519 only client" "$(tls_group "$traefik" X25519 -servername "$host")" X25519

# tlsoption NAME YAML_SPEC creates a TLSOption and points the ECDSA Ingress at it.
tlsoption() {
	kubectl apply -f - >/dev/null <<-EOF
		apiVersion: traefik.io/v1alpha1
		kind: TLSOption
		metadata:
		  name: $1
		  namespace: e2e
		spec: $2
	EOF
	kubectl -n e2e annotate ingress ing-ecdsa --overwrite "traefik.ingress.kubernetes.io/router.tls.options=e2e-$1@kubernetescrd" >/dev/null
}

tlsoption classical '{curvePreferences: [CurveP256, X25519]}'
expect_eventually "Traefik, TLSOption curvePreferences [CurveP256, X25519], hybrid only client" 60 fail tls_group "$traefik" "$HYBRID" -servername "$host"
expect_match "Traefik, TLSOption curvePreferences [CurveP256, X25519], default client" "$(tls_group "$traefik" "" -servername "$host")" '^(X25519|secp256r1|P-256|prime256v1)$'
expect_eq "report: TLSOption with classical curves" "$(wait_policy_result 120 TLSOption e2e classical pqc-traefik-tls-hybrid-key-exchange)" fail
sleep 10

# traefik_pq_warning prints the lines in which Traefik warns about curvePreferences without
# a post-quantum group.
traefik_pq_warning() {
	kubectl -n kube-system logs deploy/traefik --since=10m 2>/dev/null | grep -i 'harvest now' | grep -E 'WRN|warn' | cut -c1-200
}
info "Traefik $traefik_image with its default log level: $(traefik_pq_warning | wc -l) post-quantum warnings"

tlsoption hybrid '{minVersion: VersionTLS12, curvePreferences: [X25519MLKEM768, X25519]}'
expect_eventually "Traefik, TLSOption curvePreferences [X25519MLKEM768, X25519], default client" 60 "$HYBRID" tls_group "$traefik" "" -servername "$host"
expect_eq "Traefik, TLSOption curvePreferences [X25519MLKEM768, X25519], X25519 only client" "$(tls_group "$traefik" X25519 -servername "$host")" X25519
expect_eq "report: TLSOption with the hybrid group" "$(wait_policy_result 120 TLSOption e2e hybrid pqc-traefik-tls-hybrid-key-exchange)" pass

# The example from the hybrid key exchange guide that requires a post-quantum key exchange.
tlsoption require '{minVersion: VersionTLS13, curvePreferences: [X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024]}'
expect_eventually "Traefik, the guide's TLSOption that requires hybrid, X25519 only client" 60 fail tls_group "$traefik" X25519 -servername "$host"
expect_eq "Traefik, the guide's TLSOption that requires hybrid, hybrid client" "$(tls_group "$traefik" "$HYBRID" -servername "$host")" "$HYBRID"
expect_eq "Traefik, the guide's TLSOption that requires hybrid, SecP384r1MLKEM1024 client" "$(tls_group "$traefik" SecP384r1MLKEM1024 -servername "$host")" SecP384r1MLKEM1024
expect_eq "Traefik, the guide's TLSOption that requires hybrid, TLS 1.2 client" "$(tls_group "$traefik" "" -servername "$host" -tls1_2)" fail

tlsoption tls12 '{maxVersion: VersionTLS12}'
expect_eventually "Traefik, TLSOption maxVersion VersionTLS12" 60 TLSv1.2 tls_group "$traefik" "" -servername "$host"
expect_eq "report: TLSOption with maxVersion VersionTLS12" "$(wait_policy_result 120 TLSOption e2e tls12 pqc-traefik-tls-hybrid-key-exchange)" fail
kubectl -n e2e annotate ingress ing-ecdsa "traefik.ingress.kubernetes.io/router.tls.options-" >/dev/null

log "Traefik $TRAEFIK_LATEST with WARN logs: the warning about curvePreferences without a post-quantum group"
# K3s bundles an older Traefik. Its HelmChartConfig switches the image and the log level,
# which is ERROR by default and hides warnings.
kubectl apply -f - >/dev/null <<-EOF
	apiVersion: helm.cattle.io/v1
	kind: HelmChartConfig
	metadata:
	  name: traefik
	  namespace: kube-system
	spec:
	  valuesContent: |-
	    image:
	      registry: docker.io
	      repository: traefik
	      tag: $TRAEFIK_LATEST
	    logs:
	      general:
	        level: WARN
EOF
retry 300 bash -c "kubectl -n kube-system get deploy traefik -o jsonpath='{.spec.template.spec.containers[0].image}' | grep -q ':$TRAEFIK_LATEST'" ||
	fail "Traefik was not switched to $TRAEFIK_LATEST"
kubectl -n kube-system rollout status deploy/traefik --timeout=300s >/dev/null
expect_eventually "Traefik $TRAEFIK_LATEST, default settings, OpenSSL's default groups" 90 "$HYBRID" tls_group "$traefik" "" -servername "$host"
kubectl -n e2e annotate ingress ing-ecdsa --overwrite "traefik.ingress.kubernetes.io/router.tls.options=e2e-classical@kubernetescrd" >/dev/null
sleep 20
warnings=$(traefik_pq_warning)
if [[ -n $warnings ]]; then
	pass "Traefik $TRAEFIK_LATEST logs a warning for the classical TLSOption"
	info "${warnings:0:200}"
else
	fail "Traefik $TRAEFIK_LATEST logged no warning for the classical TLSOption"
fi
kubectl -n e2e annotate ingress ing-ecdsa "traefik.ingress.kubernetes.io/router.tls.options-" >/dev/null

# --- Envoy Gateway and cert-manager gateway-shim -------------------------------------------

log "Envoy Gateway $ENVOY_GATEWAY_VERSION"
# The chart bundles the Gateway API CRDs and their safe-upgrades policy, which K3s already
# installed: apply only Envoy Gateway's own CRDs and leave the bundled ones out.
helm pull oci://docker.io/envoyproxy/gateway-helm --version "$ENVOY_GATEWAY_VERSION" --untar --untardir "$E2E_WORK/eg" >/dev/null 2>&1 ||
	die "Envoy Gateway chart download failed"
kubectl apply --server-side -f "$E2E_WORK/eg/gateway-helm/charts/crds/crds/generated/" >/dev/null || die "Envoy Gateway CRDs"
helm upgrade --install eg "$E2E_WORK/eg/gateway-helm" --set crds.enabled=false \
	-n envoy-gateway-system --create-namespace --wait --timeout 10m >/dev/null || die "Envoy Gateway install failed"
kubectl apply -f - >/dev/null <<-'EOF'
	apiVersion: gateway.envoyproxy.io/v1alpha1
	kind: EnvoyProxy
	metadata:
	  name: clusterip
	  namespace: envoy-gateway-system
	spec:
	  provider:
	    type: Kubernetes
	    kubernetes:
	      envoyService:
	        type: ClusterIP
	---
	apiVersion: gateway.networking.k8s.io/v1
	kind: GatewayClass
	metadata:
	  name: eg
	spec:
	  controllerName: gateway.envoyproxy.io/gatewayclass-controller
	  parametersRef:
	    group: gateway.envoyproxy.io
	    kind: EnvoyProxy
	    name: clusterip
	    namespace: envoy-gateway-system
	---
	apiVersion: gateway.networking.k8s.io/v1
	kind: Gateway
	metadata:
	  name: web
	  namespace: e2e
	  annotations:
	    cert-manager.io/cluster-issuer: selfsigned
	    cert-manager.io/private-key-algorithm: ECDSA
	    cert-manager.io/private-key-size: "384"
	spec:
	  gatewayClassName: eg
	  listeners:
	    - name: https
	      protocol: HTTPS
	      port: 443
	      hostname: gw.example.test
	      tls:
	        mode: Terminate
	        certificateRefs: [{name: gw-ecdsa-tls}]
	---
	# Never programmed, no such class: only cert-manager acts on it.
	apiVersion: gateway.networking.k8s.io/v1
	kind: Gateway
	metadata:
	  name: plain
	  namespace: e2e
	  annotations:
	    cert-manager.io/cluster-issuer: selfsigned
	spec:
	  gatewayClassName: none
	  listeners:
	    - name: https
	      protocol: HTTPS
	      port: 443
	      hostname: plain.example.test
	      tls:
	        mode: Terminate
	        certificateRefs: [{name: gw-plain-tls}]
	---
	apiVersion: gateway.networking.k8s.io/v1
	kind: HTTPRoute
	metadata:
	  name: whoami
	  namespace: e2e
	  annotations:
	    cert-manager.io/cluster-issuer: selfsigned
	    cert-manager.io/private-key-algorithm: ECDSA
	    cert-manager.io/private-key-size: "384"
	spec:
	  parentRefs: [{name: web}]
	  hostnames: [gw.example.test, route.example.test]
	  rules:
	    - backendRefs: [{name: whoami, port: 80}]
EOF

log "cert-manager gateway-shim"
wait_cert gw-ecdsa-tls || fail "Certificate gw-ecdsa-tls not Ready"
wait_cert gw-plain-tls || fail "Certificate gw-plain-tls not Ready"
expect_eq "gateway-shim, ECDSA 384 annotations: Certificate privateKey" "$(cert_private_key gw-ecdsa-tls)" "ECDSA/384"
expect_eq "gateway-shim, ECDSA 384 annotations: issued key" "$(secret_key gw-ecdsa-tls)" "EC-P-384"
expect_eq "gateway-shim, no key annotations: issued key" "$(secret_key gw-plain-tls)" "RSA-2048"
expect_eq "report: Gateway with ECDSA 384 annotations" "$(wait_policy_result 120 Gateway e2e web pqc-gateway-key-annotations)" pass
expect_eq "report: Gateway without key annotations" "$(wait_policy_result 120 Gateway e2e plain pqc-gateway-key-annotations)" fail
sleep 20
expect_eq "cert-manager ignores the annotations on an HTTPRoute: Certificates in e2e" \
	"$(kubectl -n e2e get certificates -o name | sort | tr '\n' ' ')" \
	"certificate.cert-manager.io/gw-ecdsa-tls certificate.cert-manager.io/gw-plain-tls certificate.cert-manager.io/ing-acme-tls certificate.cert-manager.io/ing-default-tls certificate.cert-manager.io/ing-ecdsa-tls "
expect_eq "report: HTTPRoute with cert-manager annotations" "$(wait_policy_result 120 HTTPRoute e2e whoami pqc-httproute-annotations-no-effect)" fail

log "Envoy Gateway: hybrid key exchange and ClientTrafficPolicy"
retry 180 bash -c 'kubectl -n envoy-gateway-system get svc -l gateway.envoyproxy.io/owning-gateway-name=web -o name | grep -q .' ||
	fail "no Envoy service for Gateway web"
kubectl -n envoy-gateway-system wait --for=condition=Available deploy -l gateway.envoyproxy.io/owning-gateway-name=web --timeout=180s >/dev/null
envoy_image=$(kubectl -n envoy-gateway-system get deploy -l gateway.envoyproxy.io/owning-gateway-name=web -o jsonpath='{.items[0].spec.template.spec.containers[?(@.name=="envoy")].image}')
info "Envoy image: $envoy_image"
envoy=$(kubectl -n envoy-gateway-system get svc -l gateway.envoyproxy.io/owning-gateway-name=web -o jsonpath='{.items[0].spec.clusterIP}'):443
host=gw.example.test
expect_eventually "Envoy Gateway, default settings, OpenSSL's default groups" 90 "$HYBRID" tls_group "$envoy" "" -servername "$host"
expect_eq "Envoy Gateway, default settings, hybrid only client" "$(tls_group "$envoy" "$HYBRID" -servername "$host")" "$HYBRID"

# ctp YAML_TLS applies a ClientTrafficPolicy with that tls section to Gateway web.
ctp() {
	kubectl apply -f - >/dev/null <<-EOF
		apiVersion: gateway.envoyproxy.io/v1alpha1
		kind: ClientTrafficPolicy
		metadata:
		  name: $1
		  namespace: e2e
		spec:
		  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: web}]
		  tls: $2
	EOF
}
ctp client-tls '{ecdhCurves: [X25519]}'
expect_eventually "Envoy Gateway, ClientTrafficPolicy ecdhCurves [X25519], hybrid only client" 90 fail tls_group "$envoy" "$HYBRID" -servername "$host"
expect_eq "report: ClientTrafficPolicy with classical curves" "$(wait_policy_result 120 ClientTrafficPolicy e2e client-tls pqc-envoy-gateway-client-tls)" fail
ctp client-tls '{ecdhCurves: [X25519MLKEM768, X25519]}'
expect_eventually "Envoy Gateway, ClientTrafficPolicy ecdhCurves [X25519MLKEM768, X25519], default client" 90 "$HYBRID" tls_group "$envoy" "" -servername "$host"
expect_eventually "report: ClientTrafficPolicy with the hybrid group" 120 pass policy_result ClientTrafficPolicy e2e client-tls pqc-envoy-gateway-client-tls
ctp client-tls '{maxVersion: "1.2"}'
expect_eventually "Envoy Gateway, ClientTrafficPolicy maxVersion 1.2" 90 TLSv1.2 tls_group "$envoy" "" -servername "$host"
expect_eventually "report: ClientTrafficPolicy with maxVersion 1.2" 120 fail policy_result ClientTrafficPolicy e2e client-tls pqc-envoy-gateway-client-tls

log "Envoy Gateway: EnvoyProxy backendTLS takes the hybrid group"
kubectl apply -f - >/dev/null <<-'EOF'
	apiVersion: gateway.envoyproxy.io/v1alpha1
	kind: EnvoyProxy
	metadata:
	  name: backend-hybrid
	  namespace: e2e
	spec:
	  backendTLS:
	    minVersion: "1.2"
	    ecdhCurves: [X25519MLKEM768, X25519, P-256]
	---
	apiVersion: gateway.envoyproxy.io/v1alpha1
	kind: EnvoyProxy
	metadata:
	  name: backend-classical
	  namespace: e2e
	spec:
	  backendTLS:
	    ecdhCurves: [X25519, P-256]
EOF
expect_eq "report: EnvoyProxy backendTLS with the hybrid group" "$(wait_policy_result 120 EnvoyProxy e2e backend-hybrid pqc-envoy-gateway-backend-tls)" pass
expect_eq "report: EnvoyProxy backendTLS with classical curves" "$(wait_policy_result 120 EnvoyProxy e2e backend-classical pqc-envoy-gateway-backend-tls)" fail
