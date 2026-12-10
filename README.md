# SBOM practical usage: the document is the cheap part, the query is the program

Shelfware with excellent documentation: that is what most SBOM programs I review turn out to be. The documents are complete, current, formatted correctly in CycloneDX or SPDX -- and unusable, because nobody ever designed the question they were supposed to answer. My thesis: an SBOM is not a deliverable, it is an index, and the entire value of the program is the minutes-to-answer metric for one question: a critical CVE just dropped -- which of our deployments is affected? If that answer requires a person opening spreadsheets, the program has failed regardless of artifact quality. I have sat on both sides of this: reviewing client programs during assessments, and reaching for SBOMs myself when a Log4Shell-class event lands and someone needs an affected-engagements list in minutes, not days.

## What SBOMs answer, and what they do not

An SBOM answers exactly one question: what is inside this artifact, at which versions. It does not answer whether you are vulnerable, whether the vulnerable code path is reachable, or whether you are compliant -- those are downstream analyses that consume the SBOM as input. Programs fail when the artifact becomes the goal and the query capability is never built. The Log4Shell experience in December 2021 is the permanent case study: organizations with SBOMs answered in minutes, organizations without spent weeks grepping and guessing, and the difference was never document quality -- it was whether the documents were indexed somewhere queryable. The design lesson: design for the query, not the artifact. A searchable index of component-to-deployment mappings is the actual product, and the SBOM files are just its source data.

## Generation that survives contact with reality

Generate at build time in CI, not post hoc from running systems. Post-hoc generation misses build-time-only components, mislabels versions against what is actually deployed, and drifts the moment someone rebuilds. The concrete anchor I use:

```
    # in CI, per image, at build time
    syft myapp:1.4.2 -o cyclonedx-json > sbom-myapp-1.4.2.cdx.json
    syft myapp:1.4.2 -o spdx-json > sbom-myapp-1.4.2.spdx.json
    # then attach both to the image in the registry
    oras attach myapp:1.4.2 --artifact-type application/vnd.cncf.cyclonedx \
      sbom-myapp-1.4.2.cdx.json
```

Per-ecosystem realities decide whether the output is honest: JVM builds need the full dependency tree including provided and test-provided scopes, because Log4Shell lived in exactly the scopes lazy generators skip; Node needs lockfile-aware generation, not a parse of `node_modules`, which contains transitive states no manifest describes; Python must resolve the same environment the deployment uses or you get pins that never shipped; containers need layer-aware generation because apt and apk install into layers that filesystem-only traversal handles inconsistently. Validate every generator against ground truth once: pick one image, run `trivy image` alongside your SBOM generator, and diff component sets. A generator that disagrees with a second independent tool is wrong, and you want to learn that on a Tuesday, not during an incident.

## Formats and completeness decisions

Use CycloneDX when the consumers are security tooling -- it carries better component metadata, hashes, and VEX support for "does not affect us" statements. Use SPDX where compliance or regulatory context requires it. The format matters less than completeness and the two attributes that make the document queryable: PURLs (package URLs, e.g. `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`) for unambiguous component identification, and cryptographic hashes tying the SBOM to the exact artifact. An SBOM without hashes describes a class of builds; with hashes it describes the build you shipped, which is the only one an incident is about. Depth matters too: transitive dependencies are where the Log4Shells live, so shallow SBOMs listing only direct dependencies are decorative. For containerized estates, per-image SBOMs anchored in the registry -- generated once at build and stored with the image -- beat per-deployment attempts that drift.

## Incident response is the paying use case

When the next Log4Shell arrives, the workflow that works is: query the index for the component and version range, get back the deployment list with owners, start triage ordered by exposure rather than by who answers email first. The query itself is ordinary:

```
    jq -r '.. | objects | select(.name? == "log4j-core")
      | "\(.name) \(.version)"' sbom-*.cdx.json | sort -u
    # index-side: any PURL search across the component-to-deployment mapping
```

Organizations that rehearse this answer in under an hour; organizations that do not, answer in weeks and answer wrong. I run this drill during assessments now -- hand the team a hypothetical CVE and time the answer -- because the drill predicts incident performance better than any policy document. The use case that pays is intel-driven prioritization: CISA's Known Exploited Vulnerabilities catalog and EPSS scores change which components matter this week, and an indexed SBOM lets you re-rank the whole estate against a new KEV entry in minutes. That is vulnerability management working as designed, and SBOMs are the substrate that makes it possible at component level. Keep the deployment-to-owner mapping in the same index as the components; a component list without owners turns a ten-minute query into a day of organizational archaeology.

## Limitations to state honestly

SBOMs cover dependencies, not first-party code, not configuration, and not the runtime environment -- the xz backdoor of 2024 hid in build tooling and upstream release archives in ways dependency lists were never designed to catch. Version strings lie occasionally (vendored or patched components reporting upstream versions), and VEX exists precisely to add the "this vulnerability does not affect us because..." layer that raw SBOMs lack, at the cost of a maintenance obligation most teams underestimate. An SBOM is also a snapshot: without continuous generation on every build, it ages into fiction. State these limits in the program documentation, because oversold SBOM programs lose credibility exactly when they are needed most. I also recommend recording what the SBOM deliberately excludes -- build-time-only tooling, base-image contents if images are excluded, first-party libraries distributed outside the registry -- because an exclusion nobody wrote down becomes, in an incident, a scope argument nobody can win.

## Distribution and consumption obligations

Generating SBOMs for your own estate is half the program; the other half is handling the ones your vendors owe you. Procurement contracts increasingly require SBOM delivery per release, and I advise clients to actually open them: check PURL validity, check hashes against the delivered artifact, and check whether the vendor's transitive depth is real or direct-only decoration. A vendor SBOM that lists 40 components for a JVM application is a red flag about the vendor's build hygiene generally. The consequence: SBOM quality is becoming a vendor-selection signal, and buyers who verify them are effectively auditing supply-chain posture for free during procurement, which is the cheapest security review they will ever run.

## What the program leaves observable

| Signal | Telemetry / artifact | Meaning | Noise |
|---|---|---|---|
| SBOM present and hash-anchored per release | registry artifact attachments | generation pipeline alive | -- |
| PURL-indexed query answered in minutes | drill metrics (time-to-deployment-list) | program works | -- |
| Generator-vs-scanner component diff nonempty | periodic validation run | generator lying about the build | low |
| Vendor SBOM with direct-only depth or stale PURLs | procurement review notes | vendor hygiene signal | medium |
| KEV-driven re-ranking completed same day | prioritization pipeline logs | intel loop closed | -- |

Why I time the drill instead of reading the documentation: one client had superb CycloneDX artifacts for every service, generated for two years, stored in an artifact registry nobody but the build system could query. When I handed their team a hypothetical log4j-core CVE, the accurate answer took four days -- three of which were spent requesting registry access and parsing JSON by hand. The artifacts were excellent; the program had no front door. The metric that matters is not coverage or format compliance; it is the number of minutes between "new CVE announced" and "list of affected deployments with owners", and you only learn that number by asking the question under a clock.

## Closing

The SBOM artifact is the cheap part. The program is the query capability, the hashes, and the rehearsed drill that turns a global panic moment into a ten-minute query with an owner list attached.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
