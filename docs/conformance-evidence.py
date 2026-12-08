#!/usr/bin/env python3
"""Recomputes which Gateway API implementations are Conformant, from the raw conformance reports.

The Gateway API site generates https://gateway-api.sigs.k8s.io/docs/implementations/list/ from the
conformance reports in kubernetes-sigs/gateway-api. This script applies the same rules to the same
files, so the "Conformant" list used by website/src/content/guides/controller-matrix.md can be
checked, and read again when the list changes. Rules mirrored from the repository (main branch):

  tools/implist/main.go                      ConformantVersions: the current release and the one before
  conformance/apis/v1/conformancereport.go   ConformanceReport.IsConformant, Implementation validation
  conformance/apis/v1/profilereport.go       ProfileReport.IsConformant
  site/content/en/docs/conformance/levels.md the definition of Conformant

Those are read as they were on 2026-12-07. If the generator changes, compare the output with the
published list. Needs the GitHub CLI (gh, logged in) and yq (https://github.com/mikefarah/yq).

Usage: python3 docs/conformance-evidence.py [git ref, default main]
"""
import json
import re
import subprocess
import sys

REPO = "kubernetes-sigs/gateway-api"
SUCCESS, PARTIAL, FAILURE = "success", "partial", "failure"
RANK = {SUCCESS: 0, PARTIAL: 1, FAILURE: 2}


def gh(args):
    return subprocess.run(["gh", "api", *args], capture_output=True, check=True).stdout


def read_yaml(path, ref):
    raw = gh(["-H", "Accept: application/vnd.github.raw", f"repos/{REPO}/contents/{path}?ref={ref}"])
    return json.loads(subprocess.run(["yq", "-o=json", "."], input=raw, capture_output=True, check=True).stdout)


def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def update(old, new):
    return new if RANK[new] > RANK[old] else old


def profile_result(p):
    if not p.get("name") or not p.get("summary"):
        return FAILURE, 0
    core = p.get("core") or {}
    skips = (core.get("statistics") or {}).get("Skipped", 0)
    result = update(SUCCESS, core.get("result", FAILURE))
    if skips > 0:
        result = update(result, PARTIAL)  # a skipped Core test makes the profile Partial
    ext = p.get("extended")
    if ext:
        skips += (ext.get("statistics") or {}).get("Skipped", 0)
        if skips > 5:
            result = update(result, PARTIAL)
        result = update(result, ext.get("result", FAILURE))
    return result, skips


def implementation_valid(i):
    if not all(i.get(k) for k in ("organization", "project", "url", "version")) or not i.get("contact"):
        return False
    if not re.match(r"^https?://[^/\s]+", i["url"]):
        return False
    return not i.get("securityContact") or re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", i["securityContact"])


def classify(report):
    """Returns the Gateway and Mesh result of one report, or None for a direction it does not have."""
    results = {"gateway": None, "mesh": None}
    total_skips = 0
    for p in report.get("profiles") or []:
        direction = "mesh" if p.get("name", "").startswith("MESH") else "gateway"
        r, skips = profile_result(p)
        total_skips += skips
        results[direction] = update(results[direction] or SUCCESS, r)
    for direction, r in results.items():
        if r is None:
            continue
        if not implementation_valid(report.get("implementation") or {}) or total_skips > 5:
            results[direction] = FAILURE
    return results


def main():
    ref = sys.argv[1] if len(sys.argv) > 1 else "main"
    tree = json.loads(gh([f"repos/{REPO}/git/trees/{ref}?recursive=1"]))["tree"]
    paths = [e["path"] for e in tree]
    gen = gh(["-H", "Accept: application/vnd.github.raw", f"repos/{REPO}/contents/tools/implist/main.go?ref={ref}"]).decode()
    current = re.search(r'CurrentVersion\s*=\s*"(v\d+\.\d+)"', gen).group(1)
    previous = re.search(r"ConformantVersions\s*=\s*\[\]string\{CurrentVersion,\s*\"(v\d+\.\d+)\"", gen).group(1)
    print(f"gateway-api at {ref}; conformant reports come from {current} and {previous}")

    names = {}
    for p in paths:
        if p.startswith("conformance/list/implementations/") and p.endswith("/details.yaml"):
            d = read_yaml(p, ref)
            names[d["organization"] + "-" + d["project"]] = d["fullName"]

    conformant = {"gateway": {}, "mesh": {}}
    for p in paths:
        m = re.match(r"conformance/reports/(v\d+\.\d+)(?:\.\d+)?/.+\.yaml$", p)
        if not m or m.group(1) not in (current, previous):
            continue
        report = read_yaml(p, ref)
        impl = report["implementation"]
        name = names.get(impl["organization"] + "-" + impl["project"])
        if name is None:
            continue  # the generator logs an error for these, and lists nothing
        for direction, result in classify(report).items():
            if result == SUCCESS:
                profiles = sorted(x["name"].split("-", 1)[1] for x in report["profiles"] if x["name"].startswith("MESH") == (direction == "mesh"))
                best = conformant[direction].get(name)
                if best is None or version_tuple(report["gatewayAPIVersion"]) > version_tuple(best[0]):
                    conformant[direction][name] = (report["gatewayAPIVersion"], impl["version"], profiles, p)

    for direction, title in (("gateway", "Gateway controllers"), ("mesh", "Service meshes")):
        print(f"\nConformant {title} ({len(conformant[direction])}):")
        for name in sorted(conformant[direction], key=str.lower):
            api, version, profiles, path = conformant[direction][name]
            print(f"  {name:<32} Gateway API {api:<7} implementation {version:<22} {','.join(profiles)}")


if __name__ == "__main__":
    main()
