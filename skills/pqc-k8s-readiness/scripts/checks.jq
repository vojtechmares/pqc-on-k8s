# checks.jq - the rules of the pqc-check CLI (PQC001 to PQC014), in jq.
# https://www.pqc-on-k8s.dev/guides/cli
#
# Input:  {"items": [...]}, as collect.sh or manifests.sh write it.
# Args:   --arg profile baseline|strict   --arg inspect true|false
# Use:    jq -L <dir of this file> --arg profile baseline --arg inspect false 'include "checks"; findings' all.json
#
# Entry points:
#   findings     every finding jq can decide on its own, one object each
#   pem_items    PEM data that scan.sh checks with openssl: CA bundles, the cluster CA,
#                image signing keys and Talos CAs
#   secret_refs  TLS Secret references, for reading their certificates (secret inspection)
#   unparsed     ConfigMaps whose embedded YAML could not be parsed, to check by hand
#   key_verdict  decide a key {alg, size}, used by scan.sh for openssl output
#
# Keep it in step with cli/internal/check in the pqc-on-k8s repository.

# --- Helpers ------------------------------------------------------------------------------------
def trim: if type == "string" then sub("^\\s+"; "") | sub("\\s+$"; "") else . end;
def nonempty: type == "string" and . != "";
def obj: if type == "object" then . else {} end;
def arr: if type == "array" then . else [] end;
def strs: arr | map(select(type == "string"));
def sget(p): (try getpath(p) catch null) | if type == "string" then . else null end;
def group: (.apiVersion // "") as $v | if ($v | contains("/")) then ($v | split("/")[0]) else "" end;
def gk: "\(group)/\(.kind)";
def nsof: .metadata.namespace // "";
def ann: (.metadata.annotations // {}) | obj;
def issue($rule; $sev; $msg; $fix): {rule: $rule, severity: $sev, message: $msg, fix: $fix};
def hybrid: any(.[]; ascii_upcase | contains("MLKEM"));

# --- Keys ---------------------------------------------------------------------------------------
def keystr:
  if .alg == "Ed25519" then "Ed25519"
  elif .alg == "ECDSA" then "ECDSA P-\(.size)"
  elif .alg == "RSA" then "RSA \(.size) bit"
  else "\(.alg) \(.size)" end;
def keynote:
  if ((.defaulted // []) | length) > 0 then " (cert-manager default for unset \(.defaulted | join(" and ")))" else "" end;
# cert-manager defaults: no algorithm is RSA, no size is 2048 for RSA and 256 for ECDSA.
def cmkey($alg; $size):
  (if ($alg | nonempty) then {alg: $alg, defaulted: []} else {alg: "RSA", defaulted: ["algorithm"]} end)
  | if .alg == "Ed25519" then .size = 0
    elif ($size | type) == "number" and $size == ($size | floor) then .size = $size
    else .size = (if .alg == "ECDSA" then 256 else 2048 end) | .defaulted += ["size"] end;
# null when the key passes the profile, else the reason.
def key_verdict:
  if $profile == "strict" then
    if .alg == "ECDSA" and .size == 384 then null
    else "\(keystr) key\(keynote) is not ECDSA P-384, the only key type allowed by the strict profile" end
  elif .alg == "RSA" and .size <= 2048 then "\(keystr) key\(keynote) is at or below the 2048 bit limit"
  else null end;
def remediation:
  if $profile == "strict" then "use privateKey algorithm ECDSA with size 384"
  else "use ECDSA with size 384, or RSA with size 4096 (cert-manager accepts RSA sizes 2048, 4096 and 8192)" end;
def certkey: cmkey(sget(["spec", "privateKey", "algorithm"]); (try .spec.privateKey.size catch null));

# --- Which objects are in scope -----------------------------------------------------------------
def shim_kinds: ["networking.k8s.io/Ingress", "gateway.networking.k8s.io/Gateway",
  "gateway.networking.k8s.io/ListenerSet", "gateway.networking.x-k8s.io/XListenerSet"];
def ignored_kinds: ["gateway.networking.k8s.io/HTTPRoute", "gateway.networking.k8s.io/GRPCRoute",
  "traefik.io/IngressRoute", "traefik.io/IngressRouteTCP", "traefik.containo.us/IngressRoute",
  "traefik.containo.us/IngressRouteTCP", "projectcontour.io/HTTPProxy", "cilium.io/CiliumNetworkPolicy",
  "cilium.io/CiliumClusterwideNetworkPolicy", "ingress.pomerium.io/Pomerium", "networking.istio.io/Gateway",
  "configuration.konghq.com/TCPIngress", "apisix.apache.org/ApisixTls", "apisix.apache.org/ApisixRoute",
  "k8s.nginx.org/VirtualServer", "getambassador.io/Host", "getambassador.io/TLSContext", "citrix.com/Listener",
  "cis.f5.com/TLSProfile", "ako.vmware.com/HostRule", "zalando.org/RouteGroup"];
def workload_kinds: ["/Pod", "apps/Deployment", "apps/StatefulSet", "apps/DaemonSet", "apps/ReplicaSet", "batch/Job", "batch/CronJob"];

# Pods, ReplicaSets and Jobs that a controller owns are checked through their owner. The mirror
# Pods of static Pods name their Node as controller and are kept.
def not_controlled: [.metadata.ownerReferences | arr | .[] | select(.controller == true and .kind != "Node")] | length == 0;

def is_istio_mesh_config: (.metadata.name == "istio" or (.metadata.name | startswith("istio-"))) and ((.data.mesh? // null) | type) == "string";
def is_kubeadm_cm: (.metadata.name == "kubeadm-config" or .metadata.name == "kubelet-config") and nsof == "kube-system";
def is_root_ca_cm: .metadata.name == "kube-root-ca.crt" and nsof == "kube-system";
def is_k0s_worker_cm: ((.metadata.labels // {}) | has("k0s.k0sproject.io/worker-profile")) and nsof == "kube-system"
  and (.metadata.name | startswith("worker-config-"));
def known_cm: .metadata.name == "cilium-config" or is_istio_mesh_config or is_kubeadm_cm or is_root_ca_cm or is_k0s_worker_cm;

def in_scope:
  gk as $g
  | if $g == "/Pod" or $g == "apps/ReplicaSet" or $g == "batch/Job" then not_controlled
    elif $g == "/ConfigMap" then known_cm
    elif $g == "/Service" then ((ann["service.beta.kubernetes.io/aws-load-balancer-ssl-cert"] // "") | trim) != ""
    elif $g == "apiextensions.k8s.io/CustomResourceDefinition" then sget(["spec", "conversion", "strategy"]) == "Webhook"
    else true end;

# --- cert-manager shims (PQC002, PQC007) and ignored annotations (PQC003) ------------------------
def ingress_refs: . as $o | (.spec.tls? | arr) | to_entries[] | .key as $i | (.value | obj | .secretName) as $n
  | select($n | nonempty) | {ns: ($o | nsof), name: $n, path: "spec.tls[\($i)].secretName"};
def listener_refs: . as $o | (.spec.listeners? | arr) | to_entries[] | .key as $i
  | (.value | obj | .tls | obj | .certificateRefs | arr) | to_entries[] | .key as $j | (.value | obj) as $c
  | select((($c.kind // "") == "" or $c.kind == "Secret") and (($c.group // "") == "") and ($c.name | nonempty))
  | {ns: (if ($c.namespace | nonempty) then $c.namespace else ($o | nsof) end), name: $c.name,
     path: "spec.listeners[\($i)].tls.certificateRefs[\($j)]"};
def has_issuer: ann as $a | ($a["cert-manager.io/issuer"] | nonempty) or ($a["cert-manager.io/cluster-issuer"] | nonempty);
def shim_active:
  if .kind == "Ingress" then (has_issuer or ann["kubernetes.io/tls-acme"] == "true") and ([ingress_refs] | length > 0)
  else has_issuer and ([listener_refs] | length > 0) end;

def shim_checks:
  ann as $a
  | if ($a | has("cert-manager.io/private-key-size")) and
       (($a["cert-manager.io/private-key-size"] | tostring | trim | test("^[+-]?[0-9]+$")) | not) then
      issue("PQC007"; "warning"; "annotation cert-manager.io/private-key-size has the non-numeric value \($a["cert-manager.io/private-key-size"] | tojson)";
        "use a number such as 384")
    else
      (if ($a | has("cert-manager.io/private-key-size")) then ($a["cert-manager.io/private-key-size"] | tostring | trim | tonumber) else null end) as $size
      | (cmkey($a["cert-manager.io/private-key-algorithm"] | trim; $size) | key_verdict) as $v
      | if $v then issue("PQC002"; "error"; "cert-manager will create a Certificate with a weak key: \($v)";
          "set annotations cert-manager.io/private-key-algorithm and cert-manager.io/private-key-size; \(remediation)")
        else empty end
    end;

def ignored_checks:
  if ([.metadata.ownerReferences | arr | .[] | select(.kind == "Challenge")] | length) > 0 then empty
  else ([ann | keys[] | select(startswith("cert-manager.io/"))] | sort) as $k
    | if ($k | length) == 0 then empty
      else issue("PQC003"; "warning"; "cert-manager does not document reading annotations on \(.kind), so \($k | join(", ")) have no effect here";
        "create a Certificate with the key settings you want and reference its Secret, or put the annotations on an Ingress or Gateway that cert-manager watches") end
  end;

# --- TLS Secret references (PQC004, PQC006) -------------------------------------------------------
def nested_ref(p; $path): . as $o | sget(p) as $n | if ($n | nonempty) then {ns: ($o | nsof), name: $n, path: $path} else empty end;
def contour_refs: . as $o | sget(["spec", "virtualhost", "tls", "secretName"]) as $n | select($n | nonempty)
  | (if ($n | contains("/")) then ($n | index("/")) as $i | {ns: $n[:$i], name: $n[$i + 1:]} else {ns: ($o | nsof), name: $n} end)
  + {path: "spec.virtualhost.tls.secretName"};
def istio_gateway_refs: . as $o | (.spec.servers? | arr) | to_entries[] | .key as $i | (.value | obj | .tls | obj | .credentialName) as $n
  | select($n | nonempty) | {ns: ($o | nsof), name: $n, path: "spec.servers[\($i)].tls.credentialName", guess: true};
def apisix_refs: . as $o | sget(["spec", "secret", "name"]) as $n | select($n | nonempty) | sget(["spec", "secret", "namespace"]) as $s
  | {ns: (if ($s | nonempty) then $s else ($o | nsof) end), name: $n, path: "spec.secret"};
def pomerium_refs: (.spec.certificates? | arr) | to_entries[] | .key as $i | .value as $s
  | select(($s | type) == "string" and ($s | contains("/"))) | ($s | index("/")) as $p
  | {ns: $s[:$p], name: $s[$p + 1:], path: "spec.certificates[\($i)]"} | select(.ns != "" and .name != "");
def cilium_rule_refs($o; $prefix): . as $rule | ("ingress", "egress") as $dir
  | ($rule[$dir] | arr) | to_entries[] | .key as $i | (.value | obj | .toPorts | arr) | to_entries[] | .key as $j
  | (.value | obj | .terminatingTLS | obj | .secret | obj) as $sec | select($sec.name | nonempty)
  | {ns: (if ($sec.namespace | nonempty) then $sec.namespace else ($o | nsof) end), name: $sec.name,
     path: "\($prefix).\($dir)[\($i)].toPorts[\($j)].terminatingTLS.secret", guess: (($sec.namespace | nonempty) | not)};
def cilium_refs: . as $o
  | ((.spec? | if type == "object" then cilium_rule_refs($o; "spec") else empty end),
     ((.specs? | arr) | to_entries[] | .key as $i | .value | if type == "object" then cilium_rule_refs($o; "specs[\($i)]") else empty end));
def emissary_host_refs: . as $o | sget(["spec", "tlsSecret", "name"]) as $n | select($n | nonempty) | sget(["spec", "tlsSecret", "namespace"]) as $s
  | {ns: (if ($s | nonempty) then $s else ($o | nsof) end), name: $n, path: "spec.tlsSecret"};
def citrix_refs: . as $o | (.spec.certificates? | arr) | to_entries[] | .key as $i | (.value | obj | .secret | obj) as $s
  | select($s.name | nonempty) | {ns: (if ($s.namespace | nonempty) then $s.namespace else ($o | nsof) end), name: $s.name,
     path: "spec.certificates[\($i)].secret"};
def f5_refs: . as $o | sget(["spec", "tls", "reference"]) as $r | select($r == "secret" or $r == "hybrid")
  | ( (sget(["spec", "tls", "clientSSL"]) | {n: ., p: "spec.tls.clientSSL"}),
      ((try .spec.tls.clientSSLs catch null) | if type == "array" and all(.[]; type == "string") then . else [] end
        | to_entries[] | {n: .value, p: "spec.tls.clientSSLs[\(.key)]"}) )
  | select((.n | nonempty) and ((.n | contains("/")) | not)) | {ns: ($o | nsof), name: .n, path: .p, guess: true};
def avi_refs: . as $o | "spec.virtualhost.tls.sslKeyCertificate" as $base
  | (try .spec.virtualhost.tls.sslKeyCertificate catch null) | select(type == "object")
  | ({m: ., p: $base}, (.alternateCertificate | select(type == "object") | {m: ., p: ($base + ".alternateCertificate")}))
  | select(.m.type == "secret" and (.m.name | nonempty)) | {ns: ($o | nsof), name: .m.name, path: .p, guess: true};
def destination_rule_refs: . as $o
  | ( ((.spec.trafficPolicy? | obj) | {tp: ., p: "spec.trafficPolicy"}),
      ((.spec.subsets? | arr) | to_entries[] | {tp: (.value | obj | .trafficPolicy | obj), p: "spec.subsets[\(.key)].trafficPolicy"}) )
  | .p as $p | .tp as $tp
  | ( ($tp.tls | obj | .credentialName | select(nonempty) | {ns: ($o | nsof), name: ., path: "\($p).tls.credentialName", guess: true}),
      (($tp.portLevelSettings | arr) | to_entries[] | .key as $i | (.value | obj | .tls | obj | .credentialName) | select(nonempty)
        | {ns: ($o | nsof), name: ., path: "\($p).portLevelSettings[\($i)].tls.credentialName", guess: true}) );
def cilium_wellknown: nsof as $ns
  | "the Helm chart's default method (helm) creates RSA 2048 keys; set hubble.tls.auto.method or clustermesh.apiserver.tls.auto.method to certmanager with privateKey algorithm ECDSA and size 384, or provide your own certificates" as $fix
  | (["hubble-server-certs", "Cilium's Hubble server"], ["hubble-relay-server-certs", "Cilium's Hubble Relay server"],
     ["hubble-relay-client-certs", "Cilium's Hubble Relay client"], ["hubble-metrics-server-certs", "Cilium's Hubble metrics server"],
     ["clustermesh-apiserver-server-cert", "Cilium's Cluster Mesh API server"], ["clustermesh-apiserver-admin-cert", "Cilium's Cluster Mesh admin client"],
     ["clustermesh-apiserver-remote-cert", "Cilium's Cluster Mesh remote client"], ["clustermesh-apiserver-local-cert", "Cilium's Cluster Mesh local client"])
  | {ns: $ns, name: .[0], path: .[1], wellknown: true, fix: $fix};
def istio_wellknown: nsof as $ns | "plug in a CA with an ECDSA P-384 or RSA 4096 key in the cacerts Secret" as $fix
  | {ns: $ns, name: "cacerts", path: "istiod's plugged-in CA", keys: ["ca-cert.pem", "tls.crt"], wellknown: true, fix: $fix},
    {ns: $ns, name: "istio-ca-secret", path: "istiod's self-signed CA", keys: ["ca-cert.pem"], wellknown: true, fix: $fix};

def refs:
  gk as $g
  | if $g == "networking.k8s.io/Ingress" or $g == "configuration.konghq.com/TCPIngress" or $g == "zalando.org/RouteGroup" then ingress_refs
    elif $g == "gateway.networking.k8s.io/Gateway" or $g == "gateway.networking.k8s.io/ListenerSet" or $g == "gateway.networking.x-k8s.io/XListenerSet" then listener_refs
    elif $g == "traefik.io/IngressRoute" or $g == "traefik.io/IngressRouteTCP" or $g == "traefik.containo.us/IngressRoute" or $g == "traefik.containo.us/IngressRouteTCP"
      then nested_ref(["spec", "tls", "secretName"]; "spec.tls.secretName")
    elif $g == "traefik.io/TLSStore" or $g == "traefik.containo.us/TLSStore"
      then nested_ref(["spec", "defaultCertificate", "secretName"]; "spec.defaultCertificate.secretName")
    elif $g == "projectcontour.io/HTTPProxy" then contour_refs
    elif $g == "cilium.io/CiliumNetworkPolicy" or $g == "cilium.io/CiliumClusterwideNetworkPolicy" then cilium_refs
    elif $g == "ingress.pomerium.io/Pomerium" then pomerium_refs
    elif $g == "networking.istio.io/Gateway" then istio_gateway_refs
    elif $g == "apisix.apache.org/ApisixTls" then apisix_refs
    elif $g == "k8s.nginx.org/VirtualServer" then nested_ref(["spec", "tls", "secret"]; "spec.tls.secret")
    elif $g == "getambassador.io/Host" then emissary_host_refs
    elif $g == "getambassador.io/TLSContext" then nested_ref(["spec", "secret"]; "spec.secret") | .guess = true
    elif $g == "citrix.com/Listener" then citrix_refs
    elif $g == "cis.f5.com/TLSProfile" then f5_refs
    elif $g == "ako.vmware.com/HostRule" then avi_refs
    elif $g == "networking.istio.io/DestinationRule" then destination_rule_refs
    elif $g == "skupper.io/Link" or $g == "skupper.io/Listener" or $g == "skupper.io/Connector" or $g == "skupper.io/RouterAccess"
      then nested_ref(["spec", "tlsCredentials"]; "spec.tlsCredentials")
    elif $g == "/ConfigMap" then
      if .metadata.name == "cilium-config" then cilium_wellknown
      elif is_kubeadm_cm or is_root_ca_cm or is_k0s_worker_cm then empty
      else istio_wellknown end
    else empty end;

def intro: if .wellknown then "\(.path) uses" else "\(.path) references" end;

# The Certificates that fill each Secret, keyed namespace/secretName.
def cert_index: [.items[] | select(gk == "cert-manager.io/Certificate" and (sget(["spec", "secretName"]) | nonempty))
  | {k: "\(nsof)/\(.spec.secretName)", ns: nsof, name: .metadata.name, key: certkey}];

# Resolve a reference against the Certificates. Some resources do not state the namespace of
# the Secret; for those a unique match by name in any namespace is used, and said so.
def resolve_ref($certs):
  . as $r | "\($r.ns)/\($r.name)" as $key
  | [$certs[] | select(.k == $key)] as $m
  | if ($m | length) > 0 then {m: $m, note: ""}
    elif ($r.guess // false) then [$certs[] | select(.k | endswith("/" + $r.name))]
      | if length == 1 then {m: ., note: " (matched by Secret name only, the resource does not state the namespace of the Secret)"} else {m: [], note: ""} end
    else {m: [], note: ""} end;

def ref_checks($certs; $shim):
  . as $r | "\($r.ns)/\($r.name)" as $key | resolve_ref($certs) as $res
  | (if $shim then empty   # cert-manager owns this Certificate, PQC001 and PQC002 cover it
     else $res.m[] as $c | ($c.key | key_verdict) as $v | select($v)
       | issue("PQC004"; "error"; "\($r | intro) Secret \($key), issued by Certificate \($c.ns)/\($c.name): \($v)\($res.note)"; ($r.fix // remediation))
     end),
    (if $inspect != "true" and ($res.m | length) == 0 and ($shim | not) and (($r.wellknown // false) | not) then
       issue("PQC006"; "info"; "\($r.path) references Secret \($key), which is not managed by a Certificate in the scanned resources";
         "allow secret inspection to read the certificate in the Secret")
     else empty end);

# --- Workloads: mesh bypass (PQC008), pod certificates (PQC011), component flags (PQC009, PQC013) --
def bypass_annotations: [
  ["Istio", "traffic.sidecar.istio.io/excludeInboundPorts"], ["Istio", "traffic.sidecar.istio.io/excludeOutboundPorts"],
  ["Istio", "traffic.sidecar.istio.io/excludeOutboundIPRanges"], ["Linkerd", "config.linkerd.io/skip-inbound-ports"],
  ["Linkerd", "config.linkerd.io/skip-outbound-ports"], ["Consul", "consul.hashicorp.com/transparent-proxy-exclude-inbound-ports"],
  ["Consul", "consul.hashicorp.com/transparent-proxy-exclude-outbound-ports"], ["Consul", "consul.hashicorp.com/transparent-proxy-exclude-outbound-cidrs"],
  ["Kuma", "traffic.kuma.io/exclude-inbound-ports"], ["Kuma", "traffic.kuma.io/exclude-outbound-ports"],
  ["Kuma", "traffic.kuma.io/exclude-inbound-ips"], ["Kuma", "traffic.kuma.io/exclude-outbound-ips"]];
def bypass_issues($ann; $where; $linkerd_only):
  bypass_annotations[] | select(($linkerd_only | not) or .[0] == "Linkerd") | .[0] as $mesh | .[1] as $k
  | ($ann[$k] | if type == "string" then trim else "" end) as $v | select($v != "")
  | issue("PQC008"; "warning"; "\($where) annotation \($k)=\($v | tojson) sends this traffic past the \($mesh) proxy, so mesh mTLS does not protect it";
      "remove the exclusion, or make sure the application encrypts that traffic itself");

def pod_template:
  if .kind == "Pod" then {ann: ann, spec: (.spec | obj), path: "spec"}
  elif .kind == "CronJob" then {ann: ((try .spec.jobTemplate.spec.template.metadata.annotations catch null) | obj),
    spec: ((try .spec.jobTemplate.spec.template.spec catch null) | obj), path: "spec.jobTemplate.spec.template.spec"}
  else {ann: ((try .spec.template.metadata.annotations catch null) | obj), spec: ((try .spec.template.spec catch null) | obj), path: "spec.template.spec"} end;

def pod_cert_keys: {"RSA3072": {alg: "RSA", size: 3072}, "RSA4096": {alg: "RSA", size: 4096}, "ECDSAP256": {alg: "ECDSA", size: 256},
  "ECDSAP384": {alg: "ECDSA", size: 384}, "ECDSAP521": {alg: "ECDSA", size: 521}, "ED25519": {alg: "Ed25519", size: 0}};
def pod_cert_issues($spec; $path):
  ($spec.volumes | arr) | to_entries[] | .key as $i | (.value | obj | .projected | obj | .sources | arr) | to_entries[] | .key as $j
  | (.value | obj | .podCertificate) | select(type == "object") | .keyType as $kt | select($kt | nonempty)
  | pod_cert_keys[$kt] | select(. != null) | key_verdict as $v | select($v)
  | issue("PQC011"; "error"; "\($path).volumes[\($i)].projected.sources[\($j)].podCertificate.keyType \($kt): \($v)";
      if $profile == "strict" then "set keyType to ECDSAP384" else "set keyType to ECDSAP384, or RSA4096" end);

# --name=value or --name value in a command line: {v: value}, or null when absent.
def flag($args; $name): [$args | to_entries[] | .key as $i | .value as $a
  | if ($a | startswith("--\($name)=")) then $a[("--\($name)=" | length):]
    elif $a == "--\($name)" and ($i + 1) < ($args | length) then $args[$i + 1] else empty end]
  | if length > 0 then {v: .[0]} else null end;
def has_hybrid_id: any(.[]; (tostring | trim) as $x | $x == "4587" or $x == "4588" or $x == "4589");
def curve_fix: "add 4588 (X25519MLKEM768) to the list, or remove the list to use Go's defaults, which include it from Go 1.24 (Kubernetes 1.33)";
def curve_flag_issues($where; $value):
  if ($value | trim) == "" or ($value | split(",") | has_hybrid_id) then empty
  else issue("PQC009"; "warning"; "\($where)=\($value) names no hybrid post-quantum group, so this server never negotiates one"; curve_fix) end;
def control_plane_issues($spec; $path):
  ($spec.containers | arr) | to_entries[] | .key as $i | (.value | obj) as $c
  | ($c.command | strs) as $cmd | ($cmd + ($c.args | strs)) as $args
  | "\($path).containers[\($i)] (\($c.name // ""))" as $where
  | (flag($args; "tls-curve-preferences") | if . then curve_flag_issues($where + ": --tls-curve-preferences"; .v) else empty end),
    (if ($cmd | length) > 0 and ($cmd[0] | split("/") | last) == "kube-apiserver" and flag($args; "encryption-provider-config") == null then
       issue("PQC013"; "warning"; "\($where): kube-apiserver runs without --encryption-provider-config, so it stores Secrets in etcd unencrypted, including the private keys of TLS Secrets. Anyone who reads etcd or a backup of it gets them";
         "write an EncryptionConfiguration whose first provider for secrets is not identity, and pass it with --encryption-provider-config. The kms provider (KMS v2) keeps the key outside the cluster")
     else empty end);

def workload_checks:
  pod_template as $t | (if .kind == "Pod" then "pod" else "pod template" end) as $where
  | bypass_issues($t.ann; $where; false), pod_cert_issues($t.spec; $t.path), control_plane_issues($t.spec; $t.path);

# --- Meshes and encryption between nodes (PQC008 to PQC011) ---------------------------------------
def kubelet_curve_issues($cfg; $where):
  ($cfg | obj | .tlsCurvePreferences) as $raw
  | if ($raw | type) != "array" or ($raw | length) == 0 or ($raw | has_hybrid_id) then empty
    else issue("PQC009"; "warning"; "\($where)tlsCurvePreferences is \($raw | map(tostring) | join(", ")), with no hybrid post-quantum group, so the kubelet's TLS server never negotiates one"; curve_fix) end;

def kubeadm_keys: {"RSA-2048": {alg: "RSA", size: 2048}, "RSA-3072": {alg: "RSA", size: 3072}, "RSA-4096": {alg: "RSA", size: 4096},
  "ECDSA-P256": {alg: "ECDSA", size: 256}, "ECDSA-P384": {alg: "ECDSA", size: 384}};
def kubeadm_key_issues($cfg; $where):
  (($cfg | obj | .encryptionAlgorithm) // "" | if type == "string" then . else "" end) as $alg
  | (if $alg == "" then {a: "RSA-2048", set: "encryptionAlgorithm is not set, so kubeadm uses RSA-2048"} else {a: $alg, set: "encryptionAlgorithm is \($alg)"} end) as $s
  | kubeadm_keys[$s.a] | select(. != null) | key_verdict as $v | select($v)
  | issue("PQC012"; "error"; "\($where)\($s.set): \($v). kubeadm creates the cluster CAs, the API server, kubelet client, etcd and front proxy certificates, and the service account signing key with it";
      (if $profile == "strict" then "set encryptionAlgorithm to ECDSA-P384 (kubeadm 1.34 and later)" else "set encryptionAlgorithm to ECDSA-P384 (kubeadm 1.34 and later) or RSA-4096" end)
      + ". It applies to keys kubeadm creates after the change, so existing CAs, certificates and the service account key need a planned rotation");

# Istio's sidecars generate workload keys from the mesh-wide proxy metadata.
def istio_workload_key($md):
  ($md.ECC_SIGNATURE_ALGORITHM // "") as $alg
  | if $alg == "ECDSA" then (if $md.ECC_CURVE == "P384" then {alg: "ECDSA", size: 384} else {alg: "ECDSA", size: 256} end)
    elif $alg == "" then
      if ($md | has("WORKLOAD_RSA_KEY_SIZE")) then ($md.WORKLOAD_RSA_KEY_SIZE | trim) as $n
        | if ($n | test("^[+-]?[0-9]+$")) then {alg: "RSA", size: ($n | tonumber)} else empty end
      else {alg: "RSA", size: 2048} end
    else empty end;
def istio_mesh_checks:
  .pqcParsed.mesh as $mc | select($mc != null)
  | (($mc | obj | .defaultConfig | obj | .proxyMetadata | obj) | with_entries(.value |= tostring)) as $md
  | ($mc | obj | .tlsDefaults | obj | .ecdhCurves | strs) as $curves
  | (istio_workload_key($md) | key_verdict as $v | select($v)
      | issue("PQC011"; "error"; "data.mesh defaultConfig.proxyMetadata: \($v). Istio sidecars generate their workload certificate keys from it. A pod's proxy.istio.io/config annotation or a ProxyConfig can override it, and ztunnel does not use it";
          "set ECC_SIGNATURE_ALGORITHM: ECDSA and ECC_CURVE: P384 in meshConfig.defaultConfig.proxyMetadata" + (if $profile != "strict" then ", or WORKLOAD_RSA_KEY_SIZE: 4096" else "" end))),
    (if ($curves | length) > 0 and ($curves | hybrid | not) then
       issue("PQC009"; "warning"; "meshConfig.tlsDefaults.ecdhCurves is \($curves | join(", ")), with no hybrid post-quantum group, so gateways and TLS origination that use the mesh defaults never negotiate X25519MLKEM768";
         "put X25519MLKEM768 first in the list, or remove the list to use Envoy's default, which includes it from Envoy 1.40 (Istio 1.32)")
     else empty end);

def configmap_checks:
  if .metadata.name == "cilium-config" then
    if (.data["enable-wireguard"]? // "") == "true" then
      issue("PQC010"; "warning"; "enable-wireguard is true: Cilium encrypts traffic between nodes, and across a Cluster Mesh, with WireGuard, using an X25519 key exchange and no pre-shared key, so recorded traffic is open to a future quantum computer";
        "for traffic that must stay confidential for years, add a hybrid post-quantum key exchange on top, such as TLS 1.3 with X25519MLKEM768 in the application or a mesh that negotiates it")
    else empty end
  elif is_kubeadm_cm then
    if .metadata.name == "kubelet-config" then kubelet_curve_issues(.pqcParsed.kubelet; "data.kubelet: ")
    else (.pqcParsed.ClusterConfiguration | select(. != null)) as $cfg | kubeadm_key_issues($cfg; "data.ClusterConfiguration: ") end
  elif is_root_ca_cm then empty   # a PEM item
  elif is_k0s_worker_cm then
    ((.data.kubeletConfiguration? // "") | try fromjson catch null) as $cfg | select($cfg != null)
    | kubelet_curve_issues($cfg; "data.kubeletConfiguration: ")
  else istio_mesh_checks end;

def peer_authentication_checks:
  def mtls($path; $mode):
    if $mode == "PERMISSIVE" then "accept plaintext as well as mTLS" elif $mode == "DISABLE" then "do not use mTLS" else null end
    | select(. != null) | issue("PQC008"; "warning"; "\($path) is \($mode): the workloads it selects \(.)"; "set the mode to STRICT once every client of these workloads sends mTLS");
  mtls("spec.mtls.mode"; sget(["spec", "mtls", "mode"])),
  ((.spec.portLevelMtls? | obj) | to_entries | sort_by(.key)[] | mtls("spec.portLevelMtls[\(.key)].mode"; (.value | obj | .mode)));

def istio_gateway_checks:
  (.spec.servers? | arr) | to_entries[] | .key as $i | (.value | obj | .tls) | select(type == "object")
  | ((.maxProtocolVersion // "") as $m | select($m == "TLSV1_0" or $m == "TLSV1_1" or $m == "TLSV1_2")
      | issue("PQC009"; "warning"; "spec.servers[\($i)].tls.maxProtocolVersion is \($m), and the hybrid post-quantum key exchange needs TLS 1.3"; "remove maxProtocolVersion or set it to TLSV1_3")),
    ((.ecdhCurves | strs) as $c | select(($c | length) > 0 and ($c | hybrid | not))
      | issue("PQC009"; "warning"; "spec.servers[\($i)].tls.ecdhCurves is \($c | join(", ")), with no hybrid post-quantum group, so X25519MLKEM768 is never negotiated"; "put X25519MLKEM768 first in ecdhCurves"));

def consul_mesh_checks:
  [ ("incoming", "outgoing") as $dir | ((try .spec.tls[$dir] catch null) | obj) as $d
    | ($d.tlsMinVersion // "" | if type == "string" then . else "" end) as $min
    | ($d.tlsMaxVersion // "" | if type == "string" then . else "" end) as $max
    | ($d.ecdhCurves | strs) as $curves | "spec.tls.\($dir)" as $path
    | ($max == "TLSv1_3" or ($dir == "incoming" and ($max == "" or $max == "TLS_AUTO"))) as $allows13
    | if $max == "TLSv1_0" or $max == "TLSv1_1" or $max == "TLSv1_2" then "\($path).tlsMaxVersion is \($max), and the hybrid key exchange needs TLS 1.3"
      elif ($curves | length) > 0 and ($curves | hybrid | not) then "\($path).ecdhCurves is \($curves | join(", ")), with no hybrid post-quantum group"
      elif $min == "TLSv1_3" then empty
      elif ($curves | hybrid) and $allows13 then empty
      else "\($path) does not set tlsMinVersion TLSv1_3" end ]
  | select(length > 0)
  | issue("PQC009"; "warning"; "mesh mTLS stays on a classical key exchange: \(join("; "))";
      "on Consul 2.1 or newer, set tlsMinVersion and tlsMaxVersion to TLSv1_3 in spec.tls.incoming and spec.tls.outgoing, and set ecdhCurves to X25519MLKEM768, X25519 or leave it empty");

def consul_mode_checks:
  select(sget(["spec", "mutualTLSMode"]) == "permissive")
  | issue("PQC008"; "warning"; "spec.mutualTLSMode is permissive: the sidecars accept connections without mTLS"; "set mutualTLSMode to strict, or leave it unset, once every client is in the mesh");

def kuma_meshtls_checks:
  ("rules", "from") as $list | (.spec[$list]? | arr) | to_entries[] | .key as $i | (.value | obj | .default | obj) as $def
  | "spec.\($list)[\($i)].default" as $path
  | (select($def.mode == "Permissive") | issue("PQC008"; "warning"; "\($path).mode is Permissive: the data plane proxies accept plaintext as well as mTLS"; "set mode to Strict once every client is in the mesh")),
    (($def.tlsVersion | obj | .max) as $m | select($m == "TLS10" or $m == "TLS11" or $m == "TLS12")
      | issue("PQC009"; "warning"; "\($path).tlsVersion.max is \($m), and the hybrid post-quantum key exchange needs TLS 1.3"; "set tlsVersion.max to TLS13 or TLSAuto"));

def calico_checks:
  [("wireguardEnabled", "wireguardEnabledV6") as $f | select((.spec | obj | .[$f]) == true) | "spec.\($f)"] | select(length > 0)
  | issue("PQC010"; "warning"; "\(join(" and ")) is true: Calico encrypts traffic between nodes with WireGuard, using an X25519 key exchange and no pre-shared key, so recorded traffic is open to a future quantum computer";
      "for traffic that must stay confidential for years, add a hybrid post-quantum key exchange on top, such as TLS 1.3 with X25519MLKEM768 in the application or a mesh that negotiates it");

def submariner_checks:
  select(sget(["spec", "cableDriver"]) == "vxlan")
  | issue("PQC008"; "warning"; "spec.cableDriver is vxlan, which Submariner documents as an un-encrypted tunnel between the clusters";
      "use the libreswan or wireguard cable driver, or make sure the network between the clusters is encrypted by other means");

# --- Platform (PQC012, PQC013) ------------------------------------------------------------------------
# The bit length of a JSON Web Key's RSA modulus, from its base64url text.
def rsa_bits($n):
  ($n | sub("=+$"; "")) as $s | (($s | length) * 6 / 8 | floor) as $bytes
  | if $bytes == 0 then 0
    else ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") as $alpha
      | ((($alpha | index($s[0:1])) // 0) * 4 + (((($alpha | index($s[1:2])) // 0) / 16) | floor)) as $first
      | ([range(7; -1; -1) | select(pow(2; .) <= $first)] | first // -1) as $top
      | ($bytes - 1) * 8 + $top + 1 end;
def jwk_key:
  if .kty == "RSA" and (.n | nonempty) then {alg: "RSA", size: rsa_bits(.n)}
  elif .kty == "EC" then {"P-256": 256, "P-384": 384, "P-521": 521}[.crv // ""] | select(. != null) | {alg: "ECDSA", size: .}
  elif .kty == "OKP" and .crv == "Ed25519" then {alg: "Ed25519", size: 0}
  else empty end;
def issuer_key_checks:
  (.keys | arr) | to_entries[] | .key as $i | (.value | obj) as $k | ($k | jwk_key) | key_verdict as $v | select($v)
  | issue("PQC012"; "error"; "keys[\($i)] (kid \($k.kid // "")): the service account issuer publishes this key to verify service account tokens: \($v)";
      "replace the API server's --service-account-signing-key-file with an ECDSA P-384 key. --service-account-key-file accepts several keys, so the old public key can keep verifying existing tokens during the switch. kubeadm creates this key with its encryptionAlgorithm and keeps an existing one. On a managed cluster the provider owns the key");

def covers_secrets: any(.[]; . == "secrets" or . == "*." or . == "*.*");
# manifests.sh replaces each aescbc or aesgcm key secret with secretBytes, its length in bytes.
def encryption_checks:
  ([(.resources | arr) | to_entries[] | select(.value | obj | .resources | strs | covers_secrets)] | first) as $e
  | if $e == null then
      issue("PQC013"; "warning"; "no entry covers secrets, so Secrets are written to etcd unencrypted, including the private keys of TLS Secrets";
        "add an entry for secrets whose first provider encrypts, such as kms (KMS v2)")
    else ($e.value | obj | .providers | arr) as $p | select(($p | length) > 0) | ($p[0] | obj) as $first
      | "resources[\($e.key)].providers[0]" as $where
      | if $first | has("identity") then
          issue("PQC013"; "warning"; "\($where) is identity, so Secrets are written to etcd unencrypted, including the private keys of TLS Secrets";
            "put an encrypting provider first, such as kms (KMS v2), and keep identity after it only while existing data is rewritten")
        elif $profile == "strict" then
          first(("aesgcm", "aescbc") as $name | ($first[$name] | obj | .keys | arr) | select(length > 0) | {name: $name, bytes: (.[0] | obj | .secretBytes)})
          | select((.bytes | type) == "number" and .bytes < 32)
          | issue("PQC013"; "warning"; "\($where) is \(.name) with a \(.bytes) byte key (AES-\(.bytes * 8)); the strict profile asks for 32 byte keys (AES-256), as CNSA 2.0 does";
              "add a new first key of 32 random bytes and rewrite the Secrets, or move to the kms provider")
        else empty end
    end;

# --- Load balancers, databases, brokers and gateways (PQC009) -----------------------------------------
def aws_fix: "use an Elastic Load Balancing security policy with PQ in its name, such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09, which AWS documents as offering hybrid post-quantum key exchange";
def aws_default_cause: "the AWS Load Balancer Controller then uses its default, ELBSecurityPolicy-2016-08, unless its --default-ssl-policy flag sets another";
def is_pq: contains("-PQ-");
def ingress_checks:
  ann as $a
  | select(sget(["spec", "ingressClassName"]) == "alb" or $a["kubernetes.io/ingress.class"] == "alb")
  | select((($a["alb.ingress.kubernetes.io/certificate-arn"] // "") | trim) != "" or ((.spec.tls? | arr | length) > 0)
      or (($a["alb.ingress.kubernetes.io/listen-ports"] // "") | contains("HTTPS")))
  | (($a["alb.ingress.kubernetes.io/ssl-policy"] // "") | trim) as $p
  | if $p == "" then issue("PQC009"; "warning"; "the Application Load Balancer has an HTTPS listener and no alb.ingress.kubernetes.io/ssl-policy annotation: \(aws_default_cause), or an IngressClassParams sslPolicy applies. That default has no post-quantum key exchange"; aws_fix)
    elif ($p | is_pq | not) then issue("PQC009"; "warning"; "alb.ingress.kubernetes.io/ssl-policy is \($p), a security policy without post-quantum key exchange"; aws_fix)
    else empty end;
def aws_service_checks:
  ((ann["service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy"] // "") | trim) as $p
  | if $p == "" then issue("PQC009"; "warning"; "the Network Load Balancer has a TLS listener and no service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy annotation: \(aws_default_cause). That default has no post-quantum key exchange"; aws_fix)
    elif ($p | is_pq | not) then issue("PQC009"; "warning"; "service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy is \($p), a security policy without post-quantum key exchange"; aws_fix)
    else empty end;
def ingress_class_params_checks:
  (sget(["spec", "sslPolicy"]) // "" | trim) as $p | select($p != "" and ($p | is_pq | not))
  | issue("PQC009"; "warning"; "spec.sslPolicy is \($p), a security policy without post-quantum key exchange, for every Ingress of this class"; aws_fix);
def aws_lb_configuration_checks:
  (.spec.listenerConfigurations? | arr) | to_entries[] | .key as $i | (.value | obj) as $l
  | ($l.protocolPort // "" | tostring) as $pp | ($l.sslPolicy // "" | tostring) as $p
  | select((($pp | startswith("HTTPS:")) or ($pp | startswith("TLS:"))) and $p != "" and ($p | is_pq | not))
  | issue("PQC009"; "warning"; "spec.listenerConfigurations[\($i)] (\($pp)): sslPolicy is \($p), a security policy without post-quantum key exchange"; aws_fix);

def cnpg_checks:
  (.spec.postgresql.parameters? | obj) as $params
  | def param($k): $params[$k] | if . == null then "" else tostring | trim end;
  "with PostgreSQL 18 and OpenSSL 3.5 or newer in the image, set spec.postgresql.parameters.ssl_groups to X25519MLKEM768:X25519:prime256v1" as $fix
  | param("ssl_max_protocol_version") as $max
  | if ($max | test("^TLSv1(\\.[012])?$"; "i")) then
      issue("PQC009"; "warning"; "spec.postgresql.parameters.ssl_max_protocol_version is \($max), and the hybrid key exchange needs TLS 1.3"; "remove ssl_max_protocol_version, or set it to TLSv1.3")
    else (param("ssl_groups") | if . == "" then param("ssl_ecdh_curve") else . end) as $g
      | if $g == "" then issue("PQC009"; "warning"; "spec.postgresql.parameters sets no ssl_groups, so PostgreSQL offers its own default, X25519:prime256v1 in PostgreSQL 18, which has no hybrid post-quantum group whatever OpenSSL would offer"; $fix)
        elif ($g | split(":") | hybrid | not) then issue("PQC009"; "warning"; "spec.postgresql.parameters.ssl_groups is \($g), with no hybrid post-quantum group"; $fix)
        else empty end
    end;
def strimzi_checks:
  (.spec.kafka.config? | obj) as $cfg | select($cfg | has("ssl.enabled.protocols")) | $cfg["ssl.enabled.protocols"] as $raw
  | (if ($raw | type) == "string" then ($raw | split(",")) elif ($raw | type) == "array" then ($raw | strs) else [] end) as $p
  | select(any($p[]; trim | ascii_downcase == "tlsv1.3") | not)
  | issue("PQC009"; "warning"; "spec.kafka.config ssl.enabled.protocols is \(if ($raw | type) == "array" then "[" + ($raw | map(tostring) | join(" ")) + "]" else $raw | tostring end), without TLSv1.3, which the hybrid key exchange needs";
      "add TLSv1.3 to ssl.enabled.protocols. Java offers hybrid key exchange from JDK 27 (JEP 527)");
def rabbitmq_checks:
  [(sget(["spec", "rabbitmq", "additionalConfig"]) // "") | split("\n")[] | capture("^\\s*ssl_options\\.versions\\.[0-9]+\\s*=\\s*(?<v>\\S+)") | .v] as $v
  | select(($v | length) > 0 and (any($v[]; ascii_downcase == "tlsv1.3") | not))
  | issue("PQC009"; "warning"; "spec.rabbitmq.additionalConfig limits ssl_options.versions to \($v | join(", ")), without tlsv1.3, which the hybrid key exchange needs"; "add ssl_options.versions.N = tlsv1.3");
def envoy_tls_issues($where; $direction):
  select(type == "object")
  | "allow TLS 1.3, and put X25519MLKEM768 first in ecdhCurves, keeping X25519 for clients without it, or remove ecdhCurves to use Envoy's default, which includes it from Envoy 1.40" as $fix
  | (.maxVersion // "") as $m | (.ecdhCurves | strs) as $c
  | if $m == "1.0" or $m == "1.1" or $m == "1.2" then issue("PQC009"; "warning"; "\($where).maxVersion is \($m), so TLS \($direction) never uses the hybrid key exchange, which needs TLS 1.3"; $fix)
    elif ($c | length) > 0 and ($c | hybrid | not) then issue("PQC009"; "warning"; "\($where).ecdhCurves is \($c | join(", ")), with no hybrid post-quantum group, so TLS \($direction) never negotiates one"; $fix)
    else empty end;
def traefik_tls_checks:
  (if .kind == "TLSOption" then "from clients" else "to backends" end) as $d
  | (sget(["spec", "maxVersion"]) // "") as $m
  | ((try .spec.curvePreferences catch null) | if type == "array" and all(.[]; type == "string") then . else [] end) as $c
  | if $m == "VersionTLS10" or $m == "VersionTLS11" or $m == "VersionTLS12" then
      issue("PQC009"; "warning"; "spec.maxVersion is \($m), so TLS \($d) never uses the hybrid key exchange, which needs TLS 1.3"; "remove maxVersion, or set it to VersionTLS13")
    elif ($c | length) > 0 and ($c | hybrid | not) then
      issue("PQC009"; "warning"; "spec.curvePreferences is \($c | join(", ")), with no hybrid post-quantum group, and it replaces Go's default list, which has one"; "add X25519MLKEM768 to curvePreferences, or remove the list")
    else empty end;

# --- Distributions: k0s and Talos Linux ---------------------------------------------------------------
def arg_value($args; $name): $args | obj | .[$name] | if . == null then null elif type == "array" then {v: (strs | join(","))} else {v: tostring} end;
def k0s_checks:
  (("api", "controllerManager", "scheduler") as $f | (.spec[$f]? | select(type == "object")) as $c
    | arg_value($c.extraArgs; "tls-curve-preferences") as $e
    | if $e then curve_flag_issues("spec.\($f).extraArgs tls-curve-preferences"; $e.v)
      else flag($c.rawArgs | strs; "tls-curve-preferences") | select(. != null) | curve_flag_issues("spec.\($f).rawArgs --tls-curve-preferences"; .v) end),
  ((.spec.api? | select(type == "object")) as $api
    | select(arg_value($api.extraArgs; "encryption-provider-config") == null and flag($api.rawArgs | strs; "encryption-provider-config") == null)
    | issue("PQC013"; "warning"; "spec.api.extraArgs sets no encryption-provider-config, and k0s has no setting of its own for encryption at rest, so the API server stores Secrets in etcd unencrypted, including the private keys of TLS Secrets";
        "write an EncryptionConfiguration to the same path on every controller, and set spec.api.extraArgs encryption-provider-config to that path")),
  ((.spec.workerProfiles? | arr) | to_entries[] | (.value | obj) as $wp | kubelet_curve_issues($wp.values; "spec.workerProfiles[\(.key)] (\($wp.name // "")).values: "));
def talos_component_checks: arg_value(.extraArgs; "tls-curve-preferences") | select(. != null) | curve_flag_issues("extraArgs tls-curve-preferences"; .v);
def talos_machine_checks:
  (("apiServer", "controllerManager", "scheduler") as $f | arg_value(.cluster[$f]?.extraArgs; "tls-curve-preferences") | select(. != null)
    | curve_flag_issues("cluster.\($f).extraArgs tls-curve-preferences"; .v)),
  kubelet_curve_issues(.machine.kubelet?.extraConfig; "machine.kubelet.extraConfig: ");

# --- Dispatch -----------------------------------------------------------------------------------------
def kind_checks:
  gk as $g
  | if (workload_kinds | index($g)) then workload_checks
    elif $g == "/Namespace" then bypass_issues(ann; "namespace"; true)
    elif $g == "/ConfigMap" then configmap_checks
    elif $g == "/Service" then aws_service_checks
    elif $g == "networking.k8s.io/Ingress" then ingress_checks
    elif $g == "networking.istio.io/Gateway" then istio_gateway_checks
    elif $g == "security.istio.io/PeerAuthentication" then peer_authentication_checks
    elif $g == "consul.hashicorp.com/Mesh" then consul_mesh_checks
    elif $g == "consul.hashicorp.com/ProxyDefaults" or $g == "consul.hashicorp.com/ServiceDefaults" then consul_mode_checks
    elif $g == "kuma.io/MeshTLS" then kuma_meshtls_checks
    elif $g == "crd.projectcalico.org/FelixConfiguration" or $g == "projectcalico.org/FelixConfiguration" then calico_checks
    elif $g == "submariner.io/Submariner" then submariner_checks
    elif $g == "pqc-on-k8s.dev/ServiceAccountIssuerKeys" then issuer_key_checks
    elif $g == "kubeadm.k8s.io/ClusterConfiguration" then kubeadm_key_issues(.; "")
    elif $g == "kubelet.config.k8s.io/KubeletConfiguration" then kubelet_curve_issues(.; "")
    elif $g == "apiserver.config.k8s.io/EncryptionConfiguration" then encryption_checks
    elif $g == "elbv2.k8s.aws/IngressClassParams" then ingress_class_params_checks
    elif $g == "gateway.k8s.aws/LoadBalancerConfiguration" then aws_lb_configuration_checks
    elif $g == "postgresql.cnpg.io/Cluster" then cnpg_checks
    elif $g == "kafka.strimzi.io/Kafka" then strimzi_checks
    elif $g == "rabbitmq.com/RabbitmqCluster" then rabbitmq_checks
    elif $g == "gateway.envoyproxy.io/EnvoyProxy" then .spec.backendTLS? | envoy_tls_issues("spec.backendTLS"; "to backends")
    elif $g == "gateway.envoyproxy.io/ClientTrafficPolicy" then .spec.tls? | envoy_tls_issues("spec.tls"; "from clients")
    elif $g == "traefik.io/ServersTransport" or $g == "traefik.io/TLSOption" or $g == "traefik.containo.us/ServersTransport" or $g == "traefik.containo.us/TLSOption" then traefik_tls_checks
    elif $g == "k0s.k0sproject.io/ClusterConfig" then k0s_checks
    elif $g == "/KubeAPIServerConfig" or $g == "/KubeControllerManagerConfig" or $g == "/KubeSchedulerConfig" then talos_component_checks
    elif $g == "/KubeletConfig" then kubelet_curve_issues(.config; "config: ")
    elif $g == "/KubeEtcdEncryptionConfig" then (.config | select(type == "object") | encryption_checks | .message = "config: " + .message)
    elif $g == "pqc-on-k8s.dev/TalosMachineConfig" then talos_machine_checks
    else empty end;

def check($certs):
  . as $o | gk as $g
  | if $g == "cert-manager.io/Certificate" then
      (certkey | key_verdict) as $v | select($v) | issue("PQC001"; "error"; "spec.privateKey: \($v)"; remediation)
    else
      ((shim_kinds | index($g)) != null and shim_active) as $shim
      | (if $shim then shim_checks elif (ignored_kinds | index($g)) != null then ignored_checks else empty end),
        (refs | ref_checks($certs; $shim)),
        kind_checks
    end;

def objects: .items[] | select(type == "object" and .kind != "Secret" and in_scope);

def findings:
  cert_index as $certs
  | objects | . as $o | check($certs)
  | {rule, severity, apiVersion: $o.apiVersion, kind: $o.kind, namespace: ($o | nsof), name: ($o.metadata.name // ""), message, fix};

# PEM data for scan.sh: {rule, apiVersion, kind, namespace, name, where, what, fix, pem, base64}.
# base64 true means the field may hold base64 encoded PEM, like a caBundle.
def ca_bundle_fix: "issue the serving certificate from a CA with an ECDSA P-384 key (or RSA 4096 for the baseline profile). With cert-manager, create the CA as a Certificate with privateKey algorithm ECDSA and size 384 and let the cainjector fill caBundle. Components that create their own webhook certificates have their own setting";
def signing_fix: if $profile == "strict" then "sign with an ECDSA P-384 key and verify with its public key. cosign generate-key-pair creates ECDSA P-256 keys"
  else "sign with an ECDSA key (P-256 or P-384) or RSA 4096, and verify with its public key. cosign generate-key-pair creates ECDSA P-256 keys" end;
def talos_ca_fix: "Talos generates its CAs with ECDSA P-256 and has no setting for the key type: create the CA with the key type you want and put it in the machine configuration before the cluster is created, see the control plane guide";
def cluster_ca_fix: "the installer creates the cluster CA: set kubeadm's encryptionAlgorithm, or give K3s, RKE2, Talos or k0s your own CA before the cluster is created, see the control plane guide. Replacing the CA of a running cluster is a planned rotation. On a managed cluster the provider owns this CA";
def pem_items:
  def item($where; $pem; $b64; $rule; $what; $fix): select($pem | nonempty) | select(($pem | trim) != "")
    | {rule: $rule, where: $where, pem: $pem, base64: $b64, what: $what, fix: $fix};
  def ca($where; $pem): item($where; $pem; true; "PQC012"; "the API server trusts this CA for the TLS connection"; ca_bundle_fix);
  def sign($where; $pem): item($where; $pem; false; "PQC014"; "images signed with this key are admitted"; signing_fix);
  objects | . as $o | gk as $g
  | ( if $g == "admissionregistration.k8s.io/ValidatingWebhookConfiguration" or $g == "admissionregistration.k8s.io/MutatingWebhookConfiguration" then
        (.webhooks? | arr) | to_entries[] | ca("webhooks[\(.key)].clientConfig.caBundle"; (.value | obj | .clientConfig | obj | .caBundle))
      elif $g == "apiregistration.k8s.io/APIService" then ca("spec.caBundle"; sget(["spec", "caBundle"]))
      elif $g == "apiextensions.k8s.io/CustomResourceDefinition" then ca("spec.conversion.webhook.clientConfig.caBundle"; sget(["spec", "conversion", "webhook", "clientConfig", "caBundle"]))
      elif $g == "/ConfigMap" and is_root_ca_cm then item("data.ca.crt"; (.data["ca.crt"]? // null); false; "PQC012"; "pods use this CA to verify the API server"; cluster_ca_fix)
      elif $g == "policies.kyverno.io/ImageValidatingPolicy" or $g == "policies.kyverno.io/NamespacedImageValidatingPolicy" then
        (.spec.attestors? | arr) | to_entries[] | .key as $i | (.value | obj) as $a
        | sign("spec.attestors[\($i)].cosign.key.data"; ($a.cosign | obj | .key | obj | .data)), sign("spec.attestors[\($i)].notary.certs.value"; ($a.notary | obj | .certs | obj | .value))
      elif $g == "kyverno.io/ClusterPolicy" or $g == "kyverno.io/Policy" then
        (.spec.rules? | arr) | to_entries[] | .key as $r | (.value | obj | .verifyImages | arr) | to_entries[] | .key as $v
        | (.value | obj | .attestors | arr) | to_entries[] | .key as $a | (.value | obj | .entries | arr) | to_entries[] | .key as $e | (.value | obj) as $en
        | "spec.rules[\($r)].verifyImages[\($v)].attestors[\($a)].entries[\($e)]" as $base
        | sign("\($base).keys.publicKeys"; ($en.keys | obj | .publicKeys)), sign("\($base).certificates.cert"; ($en.certificates | obj | .cert))
      elif $g == "policy.sigstore.dev/ClusterImagePolicy" then
        (.spec.authorities? | arr) | to_entries[] | sign("spec.authorities[\(.key)].key.data"; (.value | obj | .key | obj | .data))
      elif $g == "/KubeAPIServerCAConfig" or $g == "/KubeAggregatorCAConfig" then
        (if .kind == "KubeAggregatorCAConfig" then "the API server trusts this CA for the aggregation layer" else "the API server and the kubelets trust this CA" end) as $what
        | item("issuingCA.cert"; sget(["issuingCA", "cert"]); true; "PQC012"; $what; talos_ca_fix),
          ((.acceptedCAs? | strs) | to_entries[] | item("acceptedCAs[\(.key)]"; .value; true; "PQC012"; $what; talos_ca_fix))
      elif $g == "pqc-on-k8s.dev/TalosMachineConfig" then
        ([["cluster", "ca", "crt"], "the API server and the kubelets trust this CA"], [["cluster", "aggregatorCA", "crt"], "the API server trusts this CA for the aggregation layer"],
         [["cluster", "etcd", "ca", "crt"], "etcd trusts this CA"], [["machine", "ca", "crt"], "the Talos API trusts this CA"]) as [$p, $what]
        | ($o | sget($p)) as $crt | item($p | join("."); $crt; true; "PQC012"; $what; talos_ca_fix)
      else empty end )
  | . + {apiVersion: $o.apiVersion, kind: $o.kind, namespace: ($o | nsof), name: ($o.metadata.name // "")};

# TLS Secret references for secret inspection: every reference, with whether a Certificate in
# the input fills it and whether cert-manager's shim owns the resource.
def secret_refs:
  cert_index as $certs
  | objects | . as $o | gk as $g
  | ((shim_kinds | index($g)) != null and shim_active) as $shim
  | refs | . as $r | resolve_ref($certs) as $res
  | {apiVersion: $o.apiVersion, kind: $o.kind, namespace: ($o | nsof), name: ($o.metadata.name // ""),
     ref: $r, resolved: (($res.m | length) > 0), shim: $shim, fix: ($r.fix // remediation)};

# ConfigMaps with YAML inside that collect.sh or manifests.sh could not parse (no yq or PyYAML).
def unparsed:
  objects | select(gk == "/ConfigMap")
  | select((is_kubeadm_cm and (.pqcParsed.ClusterConfiguration // .pqcParsed.kubelet) == null and ((.data.ClusterConfiguration? // .data.kubelet?) != null))
      or (is_istio_mesh_config and .pqcParsed.mesh == null))
  | "\(nsof)/\(.metadata.name)";

# Counts of the objects in scope, by kind, like pqc-check prints them.
def scanned: [objects | .kind] | "\(length) resources (\(group_by(.) | map("\(length) \(.[0])") | join(", ")))";

# --- Output of pem-keys.sh and the report -------------------------------------------------------------
# One line of pem-keys.sh output as {type, key: {alg, size}, sig, weak_sig, subject}.
def pem_line:
  capture("^(?<type>CERT|PUBKEY) +key=(?<key>.*?)(  sig=(?<sig>.*?)(?<weak> WEAK-SIGNATURE)?)?(  subject=(?<subject>.*))?$")
  | .key |= (if test("^RSA [0-9]+$") then {alg: "RSA", size: (split(" ")[1] | tonumber)}
             elif test("^ECDSA P-[0-9]+$") then {alg: "ECDSA", size: (split("-")[1] | tonumber)}
             elif . == "Ed25519" then {alg: "Ed25519", size: 0}
             else {alg: ., size: 0, unknown: true} end)
  | .weak_sig = (.weak != null) | del(.weak);

# Findings sorted like pqc-check prints them: by severity, kind, namespace, name and rule.
def rank: {"error": 2, "warning": 1, "info": 0}[.severity] // 0;
def sorted: sort_by(-rank, .kind, .namespace, .name, .rule);
def text: .[] | "\(.severity | ascii_upcase | . + (" " * (7 - length))) \(.rule)  \(.kind) \(if .namespace != "" then .namespace + "/" else "" end)\(.name)\n        \(.message)\(if (.fix // "") != "" then "\n        fix: " + .fix else "" end)\n";
