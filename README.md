# SBOM Practical Usage

A practitioner's guide to software bills of materials: generating them so they are actually complete, keeping them current without a dedicated team, and using them for the two things they are good for - vulnerability response and incident triage. I have sat on both sides: reviewing clients' SBOM programs during assessments and reaching for SBOMs myself when a Log4Shell-class CVE drops and someone asks me which engagements are affected.

## What SBOMs are for, and are not An SBOM

answers one question: what is inside this artifact. It does not answer whether you are vulnerable, whether the component is reachable, or whether you are compliant - those are downstream analyses. Programs fail when they treat the SBOM as the deliverable instead of the input to a query capability. The test I apply in reviews: a new critical CVE is announced; how many minutes until you have a list of affected deployments? If the answer involves a spreadsheet or a person, the SBOM program is shelfware regardless of how polished the documents are. Design for the query, not the artifact.

## Generation that survives

contact with reality Generate at build time in CI, not post hoc from running systems - post hoc generation inherently misses build-time-only components and mislabels versions. Use CycloneDX when the consumers are security tooling (better component metadata, VEX support) and SPDX where compliance requires it; the format matters less than the completeness. Per-ecosystem reality checks: JVM builds need the full dependency tree including provided scope; Node needs lockfile-aware generation, not a parse of node_modules; Python needs to resolve the same environment the deploy uses, or you get the wrong pins; containers need layer-aware generation because apt and apk install into layers scanners traverse inconsistently. Validate every generator against ground truth: pick one image, run `trivy image` alongside your SBOM generator, and diff. Every gap I have found in client SBOM programs came out of this five-minute check.

## Consumption: where the value is Matching SBOMs against CVE

feeds is the baseline, but false positives kill credibility fast, so add reachability filtering: a vulnerable library present but unused is a different risk than one on the request path, and VEX statements exist precisely to carry that distinction. Normalize before you match - CPE and PURL hygiene decides whether your matching works at all. For incident response, the workflow I drill with teams: CVE announcement, query all SBOMs by package and version range, output deployment list with owners, patch and verify with a re-scan. Teams that have drilled this answer in minutes; teams that have not spend three days grepping.

## Distribution and the uncomfortable part

An SBOM is an attack map.

Publishing them publicly hands an attacker your component inventory and version pins, so distribution should be behind authentication, shared with customers under agreement where required, and treated with the same sensitivity as architecture documentation. Internally, store them somewhere queryable with a retention policy tied to the artifact's lifetime - an SBOM for a build that no longer runs anywhere is clutter that slows the query down when it matters.

## Reporting angle In pentest

reports I use SBOM data to quantify exposure rather than hand-counting: "version X of library Y, which is vulnerable to CVE-Z, appears in N deployed services" is a finding with scope. When a client has no SBOM capability at all, the recommendation is scoped: start with your internet-facing services and build images, get the query workflow working, and expand. Full-estate SBOM mandates fail; targeted ones stick.

## The SBOM-versus-scanner argument

Teams sometimes ask why maintain SBOMs when they already run vulnerability scanners on deployed images. The answer is coverage and timing: scanners see what is deployed right now, SBOMs let you answer questions about what was deployed last quarter (which is exactly what an incident disclosure request asks) and about artifacts that never run through a scanner - firmware, desktop builds, artifacts you distribute to customers. I recommend treating the SBOM as the authoritative component inventory and the scanner as one consumer of it. Programs that run the two as competing systems end up with divergent inventories and divergent answers.

Scope and authorization. SBOM work in engagements uses artifacts and registries the client has placed in scope. Treat generated SBOMs as confidential regardless of engagement type.