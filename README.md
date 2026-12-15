# SBOM practical usage: the document is the cheap part, the query is the program

Shelfware with excellent documentation: that is what most SBOM programs I review turn out to be. The documents are complete, current, formatted correctly in CycloneDX or SPDX -- and unusable, because nobody ever designed the question they were supposed to answer. My thesis: an SBOM is not a deliverable, it is an index, and the entire value of the program is the minutes-to-answer metric for one question: a critical CVE just dropped -- which of our deployments is affected? If that answer requires a person opening spreadsheets, the program has failed regardless of artifact quality. I have sat on both sides of this: reviewing client programs during assessments, and reaching for SBOMs myself when a Log4Shell-class event lands and someone needs an affected-engagements list in minutes, not days.

The mental model that separates working programs from shelfware is SBOM decay. A software bill of materials is a photograph of one build, and software rebuilds constantly: base images patch, transitive dependencies float, and a document generated in March describes an artifact that no longer exists in May. Decay explains every practical failure I see -- the stale PURLs, the version strings that match nothing deployed, the incident answer that turns out wrong. It also dictates the only sustainable architecture: generation must live in the build pipeline (where every rebuild automatically refreshes the photograph), anchored to hashes (so you can tell which photograph matches which artifact), and indexed centrally (so decay of any single document never orphans the query). Programs that fight decay with manual refresh schedules lose; programs that let the build refresh it for free win.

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

## The operator's decision path

Fork one: per-image SBOMs in the registry or a central SBOM store. The tempting option is the central store, because one database feels cleaner than artifacts scattered across registries. Wrong turn -- a central store decouples the SBOM from the artifact it describes, and decoupled SBOMs decay fastest: version skew between store and registry becomes the normal state within months. Registry attachment (oras, or OCI referrers) keeps the document physically next to the image; the index then consumes registry attachments as its source. Central index, distributed artifacts -- not the reverse.

Fork two, during incident triage: trust the SBOM or re-scan live. The tempting option is re-scanning every deployment with trivy, because scanner output feels more current. Wrong for the first hour: scanning 500 images at, say, 30 seconds each is over four hours of serial work -- the SBOM query answers in seconds, and the scan is the *verification* pass for the alerting subset, not the discovery pass. Order matters under a global disclosure clock: SBOM query to scope, scanner to confirm, patch to fix.

Fork three: include test and build-time dependencies or exclude them. The tempting option is excluding, because "test deps don't ship" is defensible and halves document size. Wrong, twice over: build-time tooling is exactly where xz-style attacks landed in 2024, and test-scope JVM dependencies have shipped to production more than once through careless packaging. Include them, tagged by scope, so the query can filter rather than the generator silently omitting.

## The arithmetic of scale and decay

Sizing the program honestly helps kill the shelfware pattern. A typical JVM microservice image carries 150-300 components; a Node service with a full lockfile 400-900. At 200 services, the estate index is on the order of 100,000 component entries -- trivially small for any database, which is why "our scale is too big for indexing" is never a real excuse. Query latency under a Log4Shell-class event: a PURL-prefix query over 100k indexed rows returns in well under a second; the same question as 200 human phone calls takes, in my observed engagements, one to five days. Decay rate: base images patch monthly at best and dependency floats move weekly, so an unregenerated SBOM is materially wrong within weeks -- which is why generation must ride the build, where the marginal cost per build is seconds. And the vendor SBOM check: a JVM application whose vendor SBOM lists 40 components is missing at least 80% of its real tree, since a realistic JVM build runs 200+ nodes deep in places -- the arithmetic alone flags the decoration.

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

## Failure modes of the program

The program fails in states that look like success. The index that answers instantly but wrongly: a stale SBOM for the deployment that was rebuilt last week -- the tell is drill answers whose version strings do not match the registry tags; the wrong recovery is trusting the fast answer, the right one is hash-verifying the SBOM against the deployed artifact digest before trusting any hit list. The generator that undercounts: filesystem-only scanning of a distroless-style image or a JVM fat jar misses components the lockfile knows about -- catch it with the two-tool diff on one canonical image, run monthly. The vendor SBOM that never arrives for patch releases: contracts say "per release" and hotfixes skip the gate -- the tell is a release history with missing artifacts. And the quietest failure: the drill team is the SBOM team, so the drill passes while the on-call engineers who would actually run the query during a 2 AM Log4Shell have never seen the index. Rotate drill participation deliberately; the capability lives in the people who were not in the room when it was built.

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

## The dialectic: the strongest SBOM program is automated, hash-anchored, and VEX-fed -- and it still cannot see the build

An SBOM generated from the manifest says what the developer intended to ship. The build says what actually shipped: transitive resolution differences, lockfile drift, cached layers, a post-install script that pulled something else. Hash anchoring closes part of the gap -- recording the digests of what the build produced -- and VEX statements close another, separating affected from merely present. The remaining gap is structural: the SBOM is a claim about a build process nobody fully observes. Can that last gap close? Only by moving generation into the build itself -- hermetic builds that emit the SBOM as a byproduct rather than a scan afterward -- and even then, base images and dependency mirrors remain someone else's claim. The attacker's contribution to the dialectic is simple: they exploit the gap between claim and artifact, and every real-world dependency confusion and typosquat incident is an SBOM blind spot made concrete. The program's honest position: measure the claim-versus-artifact delta on every build (the drift gate later in this file), publish the delta internally, and treat a widening delta as a supply-chain incident before it becomes one. The alternative -- a compliance-grade SBOM nobody diffs -- is paperwork with a version number.

## End-to-end trace: one CVE from disclosure to verified fix, through the index

Follow the vulnerability and the program's machinery at each step. (1) Disclosure -- the advisory drops with a CVE and affected-version ranges; hours matter, so the alert is automated, not read. (2) Match -- the index intersects the advisory against every stored SBOM; three services match by package name, one by exact version, and the match output carries the artifact hashes so nobody re-scans to confirm. (3) Disambiguate -- the VEX feed says one of the three ships the vulnerable code path disabled; the other two are live exposures, and the distinction is recorded, not argued. (4) Triage -- exposure context (internet-facing? auth required? data touched?) converts the match into a ranked work item with the SBOM evidence attached. (5) Fix -- the dependency bump goes through the normal PR path; the build regenerates the SBOM, and the diff proves the vulnerable version left the graph rather than moved to a transitive slot. (6) Verify -- the deployment's attestation carries the new SBOM hash, and a post-deploy query confirms no runtime image still matches the vulnerable digest. (7) Close -- the incident record cites the SBOM artifacts, so next quarter's audit is a query, not a reconstruction. The trace took a day where a manifest-only program would still be arguing about whether the package was really present; that difference is the entire business case.

## Actor tiers on the same weakness

A script-driven attacker scans public registries for internal-looking package names and claims the unclaimed ones; dependency confusion is their commodity play, and your SBOM never sees it because the malicious version enters through resolution, not the manifest. A targeted adversary picks one build dependency of one product and invests weeks in a believable typosquat; the drift gate catches them only if it runs on every build and compares against the resolved lockfile, which few programs do. A patient intrusion set attacks the mirror or the base image -- layers below where most SBOM tooling looks -- and their signature is a hash mismatch between the mirror's claim and the artifact's digest, which is why hash anchoring survives every tier while manifest fidelity survives none of them.

## Detection artifact: the SBOM drift gate

```text
# check: SBOM drift gate on every build
# intent: keep the SBOM a claim about this artifact, not about the manifest
INPUT:    manifest-declared deps, lockfile-resolved deps, artifact SBOM,
          image layer inventory, base-image SBOM (with digest)
CHECK-A:  artifact SBOM vs lockfile -> any unresolved transitive delta = FAIL
CHECK-B:  layer inventory vs artifact SBOM -> unlisted binary present = FAIL
CHECK-C:  base-image digest vs approved digest set = FAIL on mismatch
CHECK-D:  SBOM hash vs build attestation = FAIL on mismatch (post-build edit)
OUTPUT:   signed SBOM + attestation only on PASS; failures block promotion
TUNE:     monthly review of CHECK-A deltas; recurring deltas = tooling bug
```

The gate is the program's teeth: without it, the SBOM is documentation, and documentation is exactly what the adversary assumes you will not diff.

## What I would hunt next

Two fronts. First: SBOM-to-incident retrodiction -- for the last two years of public supply-chain incidents, ask which programs' drift gates would have caught it, at which check; the pattern would show where the standard needs a mandatory check it currently leaves optional. Second: runtime reconciliation -- comparing the SBOM against what the process table actually loads would catch the deepest blind spot (code loaded from outside the image), and eBPF-based load tracking makes it feasible today. Both are measurement problems, and both depend on the drift gate existing first, which is the sequencing argument for building the boring gate before the clever analysis.

## Proof of concept

v5-poc/sbom-practical-usage-poc.py is the drift gate reduced to stdlib: it diffs the SBOM's component set against the lockfile manifest the build actually used, checks every component against a local advisory fixture, and prints the verdict the CI gate should enforce. The core:

```python
elif sbom[name] != version:
    drift += 1
    print("[drift ] manifest has %s@%s -- SBOM says %s"
          " -> version drift" % (name, version, sbom[name]))
```

Expected output: a `[drift ]` line for the manifest's `requests` that the SBOM never lists, a version-drift line where the SBOM claims `flask` 2.2.5 while the manifest resolved 2.3.2, a `[cve ]` line failing `jinja2@3.1.2` on CVE-2024-22195 (fixed in 3.1.3), a `[ghost ]` line for the SBOM's `werkzeug` that no manifest justifies, and a `[gate ]` summary of `BLOCK`. The SBOM as a claim about the artifact is only as good as this diff -- without the gate, the document drifts the first time a resolver re-runs.

## The lab

v5-lab/sbom-practical-usage-lab.yml runs the gate in a stock python container against v5-lab/sbom-practical-usage-fixture/, exiting non-zero on any drift or vulnerable component -- the same exit code a build pipeline needs to fail the job. The incident-response use case from the notes is the same query run at disclosure time instead of build time.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where it breaks at scale
SBOM generation is a solved problem; the senior surface is *SBOM consumption* — an inventory nobody queries is compliance theater. At scale the artifact earns its keep in three moments: the next log4shell (time-to-answer: hours, not weeks), the supplier assessment (can the vendor answer with an SBOM, and is it accurate — test one), and the incident scoping (which builds shipped the vulnerable component, generated from the SBOM graph, not from memory). The senior deliverable is the query infrastructure and the drill results, not the JSON.

### The advanced variant
Two disciplines past generation: *accuracy auditing* (SBOMs drift from reality the day after generation; sample-audit them against actual deployed artifacts — unpack a container and diff its contents against the claimed SBOM, because the gap between claimed and actual is where incidents hide), and *the relationship layer* (component lists without dependency edges cannot answer propagation questions; invest in the graph, not the list). The advanced validation is a timed drill: inject a synthetic vulnerability notice and measure how long the pipeline takes to produce the affected-deployment list.

### The hand-off
The generation-side pipeline context is `ci-cd-security-checklist`; the supply-chain trust flow is `supply-chain-attack-surface`; the vulnerability-response loop pairs with `vulnerability-management-playbook`.
