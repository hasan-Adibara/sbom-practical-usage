#!/usr/bin/env python3
# LAB-ONLY: adjudicates an SBOM you generate yourself (fixture in the lab).
# No downloads, no builds -- this is the SBOM drift gate, the check that
# decides whether the document still describes the artifact it ships with.
#
# What it proves: SBOM-to-manifest drift and CVE exposure are computable
# against a CycloneDX-style JSON component list. The script (1) diffs the
# SBOM's component set against the lockfile manifest the build actually used,
# (2) checks every component name@version against a local advisory feed
# fixture, and (3) stamps the verdict the gate should enforce.
#
# Expected output shape:
#   [drift ] manifest has flask@2.3.2 -- SBOM says 2.2.5 -> version drift
#   [drift ] manifest has requests@2.31.0 -- absent from SBOM -> missing
#   [cve   ] jinja2@3.1.2 -> CVE-2024-22195 (fixed in 3.1.3) -> FAIL
#   [gate  ] 6 components: 2 drift, 1 vulnerable, 2 unreviewed -> BLOCK

import json
import sys

# Local advisory fixture: component name -> list of (cve, fixed_in).
ADVISORIES = {
    "jinja2": [("CVE-2024-22195", "3.1.3")],
    "cryptography": [("CVE-2024-0727", "42.0.2")],
}


def parse_lockfile(path):
    """Fixture: 'name==version' lines, comments with #."""
    out = {}
    for line in open(path, encoding="ascii"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, _, version = line.partition("==")
        out[name.strip()] = version.strip()
    return out


def parse_sbom(path):
    """CycloneDX-style JSON fixture with a components array."""
    with open(path, encoding="ascii") as fh:
        doc = json.load(fh)
    return {c["name"]: c["version"] for c in doc["components"]}


def version_ge(v, floor):
    def key(s):
        return [int(x) for x in s.split(".")]
    try:
        return key(v) >= key(floor)
    except ValueError:
        return False


def main():
    lock_path = sys.argv[1] if len(sys.argv) > 1 else "requirements.lock"
    sbom_path = sys.argv[2] if len(sys.argv) > 2 else "sbom.json"
    lock = parse_lockfile(lock_path)
    sbom = parse_sbom(sbom_path)
    drift = 0
    for name, version in sorted(lock.items()):
        if name not in sbom:
            drift += 1
            print("[drift ] manifest has %s -- absent from SBOM -> missing"
                  % (name + "@" + version))
        elif sbom[name] != version:
            drift += 1
            print("[drift ] manifest has %s@%s -- SBOM says %s"
                  " -> version drift" % (name, version, sbom[name]))
    vulnerable = 0
    unreviewed = 0
    for name, version in sorted(sbom.items()):
        hits = ADVISORIES.get(name, [])
        for cve, fixed in hits:
            if not version_ge(version, fixed):
                vulnerable += 1
                print("[cve   ] %s@%s -> %s (fixed in %s) -> FAIL"
                      % (name, version, cve, fixed))
        if name not in lock:
            unreviewed += 1
            print("[ghost ] SBOM lists %s@%s not in manifest -> unreviewed"
                  % (name, version))
    print("[gate  ] %d components: %d drift, %d vulnerable, %d unreviewed"
          " -> %s" % (len(sbom), drift, vulnerable, unreviewed,
                      "BLOCK" if drift or vulnerable else "PASS"))
    return 1 if drift or vulnerable else 0


if __name__ == "__main__":
    sys.exit(main())
