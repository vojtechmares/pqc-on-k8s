#!/usr/bin/env bash
# Runs the end-to-end tests on a disposable Linux host (Ubuntu, amd64) over SSH, as root,
# one test at a time. Each test installs what it needs, checks it, and removes it again.
#
#   E2E_HOST=root@203.0.113.10 e2e/run.sh kyverno-cli k3s
#   e2e/run.sh -H root@203.0.113.10 all
#
# Tests: kyverno-cli kyverno-cluster ingress-gateway kubeadm k3s rke2 k0s (all runs every one).
# E2E_KEEP=1 leaves the cluster of the last test running. Logs go to $E2E_LOGS.
#
# The host reboots after each test: the uninstall scripts and the teardowns remove the
# files, processes and firewall rules, but CNI plugins also leave kernel network state
# that broke pod networking of the next cluster. E2E_REBOOT=0 skips the reboot.

set -euo pipefail
cd "$(dirname "$0")/.."

all=(kyverno-cli kyverno-cluster ingress-gateway kubeadm k3s rke2 k0s)
host=${E2E_HOST:-}
while getopts H: opt; do
	case $opt in
	H) host=$OPTARG ;;
	*) exit 2 ;;
	esac
done
shift $((OPTIND - 1))
[[ -n $host ]] || { echo "set E2E_HOST or pass -H user@host" >&2; exit 2; }
tests=("$@")
if [[ ${#tests[@]} -eq 0 || ${tests[0]} == all ]]; then tests=("${all[@]}"); fi
for t in "${tests[@]}"; do
	[[ -f e2e/tests/$t.sh ]] || { echo "unknown test: $t (one of: ${all[*]})" >&2; exit 2; }
done

logs=${E2E_LOGS:-${TMPDIR:-/tmp}/pqc-e2e-logs}
mkdir -p "$logs"

GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go -C cli build -trimpath -o ../bin/pqc-check-linux-amd64 ./pqc-check

remote=/root/pqc-e2e
ssh "$host" "mkdir -p $remote/bin && command -v rsync >/dev/null || apt-get install -y -qq rsync >/dev/null"
rsync -a --delete policy e2e "$host:$remote/"
rsync -a bin/pqc-check-linux-amd64 "$host:$remote/bin/pqc-check"

# Version overrides from lib.sh are passed through.
env_vars="E2E_KEEP=${E2E_KEEP:-}"
for v in K8S_VERSION K3S_VERSION RKE2_VERSION K0S_VERSION KYVERNO_VERSION KYVERNO_CHART_VERSION \
	CERT_MANAGER_VERSION GATEWAY_API_VERSION ENVOY_GATEWAY_VERSION TRAEFIK_LATEST HELM_VERSION FLANNEL_VERSION; do
	[[ -n ${!v:-} ]] && env_vars+=" $v=${!v}"
done

reboot_host() {
	echo "### rebooting $host"
	local boot_id new_id
	# Without the boot ID from before, any later login would pass as a reboot.
	boot_id=$(ssh -o ConnectTimeout=10 -o BatchMode=yes "$host" cat /proc/sys/kernel/random/boot_id) || boot_id=
	if [[ -z $boot_id ]]; then
		echo "### cannot log in to $host to reboot it" >&2
		return 1
	fi
	# The connection drops as the host goes down, so the exit status says nothing.
	ssh -o BatchMode=yes "$host" 'systemctl reboot' >/dev/null 2>&1 || true
	sleep 15
	for _ in $(seq 1 60); do
		new_id=$(ssh -o ConnectTimeout=5 -o BatchMode=yes "$host" cat /proc/sys/kernel/random/boot_id 2>/dev/null) || new_id=
		if [[ -n $new_id && $new_id != "$boot_id" ]]; then return 0; fi
		sleep 5
	done
	if [[ -n $new_id ]]; then
		echo "### $host did not reboot" >&2
	else
		echo "### cannot log in to $host after the reboot" >&2
	fi
	return 1
}

rc=0
for t in "${tests[@]}"; do
	echo "### $t"
	if ssh "$host" "cd $remote && $env_vars bash e2e/tests/$t.sh" 2>&1 | tee "$logs/$t.log"; then
		echo "### $t: passed"
	else
		echo "### $t: FAILED, see $logs/$t.log"
		rc=1
	fi
	if [[ -z ${E2E_KEEP:-} && ${E2E_REBOOT:-1} != 0 ]]; then
		reboot_host || exit 2
	fi
done
exit $rc
