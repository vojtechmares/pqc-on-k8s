#!/bin/sh
# compare-with-cli.sh - check that the agent skill's rules (pqc-k8s-readiness/scripts/checks.jq)
# give the same findings as pqc-check on the shared fixtures, for both profiles.
# Run from the repository root with `make test-skill`. Needs bin/pqc-check, jq, openssl, and yq
# (mikefarah) or python3 with PyYAML.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
scripts="$root/skills/pqc-k8s-readiness/scripts"
fixtures="$root/policy/tests/fixtures"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

status=0
for profile in baseline strict; do
  sh "$scripts/manifests.sh" "$work/$profile" "$fixtures" > /dev/null
  sh "$scripts/scan.sh" "$work/$profile" --profile "$profile" --min-severity info > "$work/$profile.skill"
  "$root/bin/pqc-check" -f "$fixtures" --profile "$profile" --min-severity info > "$work/$profile.cli" || true
  # The finding lines: severity, rule, kind and resource, in order.
  grep -E '^(ERROR|WARNING|INFO) ' "$work/$profile.cli" > "$work/$profile.cli.heads"
  grep -E '^(ERROR|WARNING|INFO) ' "$work/$profile.skill" > "$work/$profile.skill.heads"
  if diff -u "$work/$profile.cli.heads" "$work/$profile.skill.heads"; then
    echo "$profile: $(grep -c . "$work/$profile.cli.heads") findings, same as pqc-check"
  else
    echo "$profile: the skill and pqc-check differ" >&2
    status=1
  fi
done
exit $status
