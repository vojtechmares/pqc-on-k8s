#!/usr/bin/env bash
# Runs the policies through the Kyverno CLI, without a cluster: the kyverno-test.yaml files,
# and every fixture of policy/tests/cases.yaml against the policies of each profile, the
# same selection as the cel-go checks in policy/tests/celcheck.

source "$(dirname "$0")/../lib.sh"

teardown() { remove_tools; }

e2e_setup
install_yq
install_kubectl

log "Kyverno CLI $KYVERNO_VERSION"
curl -fsSL "https://github.com/kyverno/kyverno/releases/download/$KYVERNO_VERSION/kyverno-cli_${KYVERNO_VERSION}_linux_x86_64.tar.gz" |
	tar -xz -C "$E2E_TOOLS" kyverno || die "Kyverno CLI download failed"
info "$(kyverno version | head -1)"

log "kyverno test policy/tests"
out=$(cd "$E2E_ROOT" && kyverno test policy/tests 2>&1)
rc=$?
line=$(grep 'Test Summary' <<<"$out")
if [[ $rc -eq 0 && $line == *" 0 tests failed"* ]]; then
	pass "kyverno test: ${line#Test Summary: }"
else
	tail -40 <<<"$out"
	fail "kyverno test: exit $rc, ${line:-no summary}"
fi

log "kyverno apply on a rendered profile"
# The kustomizations also render the kyverno-rbac.yaml ClusterRoles, and the CLI loads no
# policy from a file that holds anything else, without an error. Keep only the policies.
kubectl kustomize "$E2E_ROOT/policy/kyverno" >"$E2E_WORK/rendered.yaml"
yq 'select(.kind == "ValidatingPolicy")' "$E2E_WORK/rendered.yaml" >"$E2E_WORK/rendered-policies.yaml"
fixture=$E2E_ROOT/policy/tests/fixtures/cert-rsa-2048.yaml
expect_match "kyverno apply, rendered default profile without the ClusterRoles" \
	"$(kyverno apply "$E2E_WORK/rendered-policies.yaml" --resource "$fixture" 2>&1 | grep -E '^pass: ')" 'fail: 1,'
expect_match "kyverno apply, rendered default profile with the ClusterRoles loads no policy" \
	"$(kyverno apply "$E2E_WORK/rendered.yaml" --resource "$fixture" 2>&1 | grep -E '^pass: ')" '^pass: 0, fail: 0,'

log "kyverno apply: every fixture against each profile"
for profile in baseline strict; do
	dir=$E2E_WORK/policies-$profile
	mkdir -p "$dir"
	while IFS= read -r f; do
		rel=${f#"$E2E_ROOT"/policy/kyverno/}
		cp "$f" "$dir/${rel//\//_}"
	done < <(kyverno_policies "$profile")
	info "$profile: $(find "$dir" -name '*.yaml' | wc -l) policies"
done

# Without a cluster the Kyverno CLI turns a kind into a resource name with Kubernetes'
# UnsafeGuessKindToResource: Gateway becomes gatewaies, Mesh meshs, ProxyDefaults
# proxydefaultses, Pomerium pomeriums and IngressClassParams ingressclassparamses. The
# policies name the real resources, so the CLI applies none of them to these kinds.
# The kyverno-cluster test checks them in a cluster.
cli_unmatched="Gateway Mesh ProxyDefaults Pomerium IngressClassParams"

checked=0
mismatches=0
unmatched=0
while IFS=$'\t' read -r file want_baseline want_strict; do
	kind=$(yq -r '.kind' "$E2E_ROOT/policy/tests/$file")
	for profile in baseline strict; do
		want=$want_baseline
		[[ $profile == strict ]] && want=$want_strict
		out=$(kyverno apply "$E2E_WORK/policies-$profile" --resource "$E2E_ROOT/policy/tests/$file" 2>&1)
		line=$(grep -E '^pass: [0-9]+, fail: [0-9]+' <<<"$out" | tail -1)
		if [[ -z $line ]]; then
			got="error"
		elif [[ $line =~ error:\ ([0-9]+) && ${BASH_REMATCH[1]} -gt 0 ]]; then
			got="error"
		elif [[ $line =~ fail:\ ([0-9]+) && ${BASH_REMATCH[1]} -gt 0 ]]; then
			got="fail"
		else
			got="pass"
		fi
		checked=$((checked + 1))
		if [[ " $cli_unmatched " == *" $kind "* ]]; then
			[[ $line == "pass: 0, fail: 0,"* ]] || fail "kyverno apply $file ($profile): the CLI now applies a policy to $kind, update cli_unmatched"
			unmatched=$((unmatched + 1))
			continue
		fi
		if [[ $got != "$want" ]]; then
			mismatches=$((mismatches + 1))
			fail "kyverno apply $file ($profile): got $got, want $want"
			grep -E 'failed|error|Error' <<<"$out" | head -5 | sed 's/^/     /'
		fi
	done
done < <(yq -r '.cases[] | [.file, .baseline, .strict] | @tsv' "$E2E_ROOT/policy/tests/cases.yaml")

if [[ $mismatches -eq 0 && $checked -gt 0 ]]; then
	pass "kyverno apply: $((checked - unmatched)) fixture and profile pairs match cases.yaml"
fi
info "kyverno apply: $unmatched pairs of the kinds $cli_unmatched not applied by the CLI, as expected"
