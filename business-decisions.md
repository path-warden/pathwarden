# PathWarden — Business Decisions Log

A running record of business-model analysis and decisions, for continuity across conversations.

---

## 1. Market analysis (2026-07-07): continue as commercial open-source

Deep-research market analysis completed 2026-07-07 (verified-claim synthesis; sources cited in the original chat report).

**Conclusion:** Continue PathWarden. Market gap is real — Teleport relicensed (Dec 2023 Apache 2.0→AGPLv3 source; June 2024 v16 binaries→proprietary, Community Edition restricted to <100 employees AND <$10M revenue), retired its SMB "Team" plan in 2024, and deliberately vacated SMB/mid-market. But the wedge is NOT price alone — $0 OSS alternatives already exist (Octelium, Warpgate, JumpServer, Hoop.dev). The wedge is: **no-caps open license + transparent published per-user pricing + compliance features Teleport gates to Enterprise** (OIDC/SSO, session recording, SOC 2/HIPAA packs).

**Model chosen path:** (a) commercial open-source first — FSL (2-yr auto-convert to Apache 2.0) or AGPL core + CLA. Donations model ruled out (Authelia: zero revenue, can't fund a security audit). Foundation path deferred — foundations give neutrality, not funding; revisit only if a corporate sponsor materializes.

**Benchmarks:** SOC 2 first-year all-in ~$20–35k (small SaaS), $15–40k/yr recurring, Type 2 takes 6–12 months. Bootstrapped security exit benchmark: sub-$50M acquisitions common; Thinkst Canary $19M ARR shows the bootstrapped ceiling.

---

## 2. AI-recreation risk analysis (2026-07-09): does source-available licensing still protect?

**Question raised:** Given the plan to release the majority of source under a tight license while monetizing paid auditing features and a hosted option — in a climate where AI is widely available, couldn't others simply breach the license and recreate the code with AI tools?

**Assessment:** The concern is valid, but aimed at the wrong layer — and PathWarden itself is the proof.

### Yes, AI makes license-laundering cheap. But it makes *legal* recreation even cheaper, and that was always allowed.

A tight license (FSL, BSL, AGPL) protects the copyrighted *expression* of the code — it has never protected the functionality. Clean-room reimplementation of an entire product has been legal for decades. What's changed is the cost curve: an AI-equipped competitor doesn't need to breach the license to recreate PathWarden, because the feature matrix, docs, threat model, and public API surface are a sufficient spec. The uncomfortable mirror: PathWarden is itself a fast, largely AI-accelerated reconstruction of Teleport's core capabilities without touching Teleport's AGPL code. If that could be done to a company with a 9-year head start, someone can do it to PathWarden — *regardless* of the license chosen, and regardless of whether the source is published at all. Withholding source raises a cloner's cost only marginally; the license-breach scenario is actually the clumsy version of the attack.

So the right conclusion isn't "don't open the code" — it's "stop expecting any code, open or closed, to be the moat."

### AI arguably strengthens the case for releasing source

If secrecy no longer protects functionality, then closed source buys almost nothing while costing the one thing the market analysis identified as the wedge: transparency and trust with security buyers who were burned by Teleport's relicensing. Closing the source would give up the differentiator to defend an asset that's already indefensible.

Meanwhile the license still does the one job that matters legally: FSL/AGPL-style terms are enforceable against the *visible, well-capitalized* infringer — a cloud provider or established vendor hosting the code as a service. Those actors can't hide and won't litigate their way through a clear license; that's exactly who BSL/FSL were designed for. The fly-by-night rebrand that AI-launders the code was never going to pay, was never going to win compliance-driven buyers, and would have cloned from the docs anyway.

### Audit the planned paid tier for AI-cloneability

This is where the question has real teeth. If the monetization is *closed-source features* (advanced session recording, compliance reporting), those are exactly as recreatable-by-AI as the open core — the feature's existence and behavior is the spec. What doesn't clone:

- **Hosted/managed offering** — operations, uptime, and upgrades are labor, not code.
- **Trust artifacts** — a SOC 2 report, external audit, signed releases with a real supply chain, CVE response track record. A clone ships none of these, and the target buyer (compliance-driven SMB) is precisely the buyer who *cannot* adopt software from an unaccountable vendor. The target market self-selects against clones.
- **Continuity** — security infrastructure is bought as a stream of patches and disclosures, not a snapshot. A forked codebase without the team behind it is a liability the moment the first CVE lands.
- **Compliance packs as attestation, not code** — an evidence pack is only worth something signed by the actual vendor. Lean the paid tier toward things that are institutionally non-copyable rather than technically gated.
- **The importer and docs-as-product** — distribution and switch-cost advantages compound; a clone starts at zero.

### Caveat

FSL's 2-year auto-conversion to Apache means the business is already committed to the position that 2-year-old code has no standalone value. That's the correct bet in an AI climate — it just means the business has to keep earning its revenue at the head of the release train, which the hosted + trust + compliance model does and a feature-gate model doesn't.

### Bottom line

Keep the plan from the v1.0.0 gameplan — license for legal leverage against hosted resellers and for buyer trust, **not** as copy protection. The defense against AI recreation isn't the license; it's being the accountable vendor with the audit trail, the patch stream, and the migration path, in a market segment that structurally can't buy from clones. One adjustment: when speccing the paid tier, weight it toward **attestation and operations over closed features**, because closed features are the part of the model AI genuinely erodes.

---

## 3. Business model & pricing selected (2026-07-12)

Full analysis in `business-model-pricing-analysis.md`. Decisions:

- **Model:** open core with **zero capability gating** (FSL, README no-caps promise) + an **accountability subscription** — support SLA, compliance evidence packs, witness-checkpoint attestation, LTS, private advisories. Feature-gated open core explicitly rejected (destroys the wedge; AI-cloneable per §2 above). Hosted **PathWarden Cloud is phase 2**, gated on SOC 2 Type 2 + ~15 self-hosted customers.
- **Metric:** per **human** user/month; **machine identities free and unlimited** (deliberate contrast with Hoop's per-identity pricing). $3k/yr plan minimum; published volume bands so large teams never compute past Teleport's entry price.
- **Price:** Pro **$15/user/mo** annual ($18 monthly); Enterprise from a **published** $20k/yr floor; Cloud later at +$6/user/mo.
- **Standing rule:** paid tiers may only ever contain accountability, operations, and attestation — never capabilities. New features land in Community.
- **Pricing-change policy** (12-month notice, ≥24-month grandfathering) publishes with the pricing page — the transparency wedge must cover pricing, not just source.
- **Year-1 target:** ~21 customers / $150k ARR (funds SOC 2 recurring + external audit + founder draw).

## 4. Go decision & launch plan (2026-07-12)

Assessed "is this a good product to enter with, given the differentiators but the ramp friction": **yes** — the build risk is already spent, the Teleport mid-market vacancy is structural (they can't reprice down without cannibalizing enterprise), the downside is bounded (~$30–55k year-one floor), and the ramp friction (trust accumulation) is the same thing as the moat. The dominant risk is **obscurity, not competition** — the funnel needs ~1,000–2,000 active deployments for ~21 conversions. Known weakness to manage honestly: the vendor-accountability pitch vs our own launch-day solo-founder reality.

Launch plan executed as `launch-plan.md`: 11 hard release gates (unwaivable), 4 wedge items with a Week-8 descope review, launch target **week of 2026-10-05**, and pre-committed check-ins at L+30/90/180/270/365 — including the conversion-<0.5% → pull-Cloud-forward trigger and the L+365 honest-bands continue/park decision. *(Timeline and SOC 2 sequencing superseded same day by decision #5.)*

## 5. SOC 2 re-sequencing & timeline re-cut for founder capacity (2026-07-12)

Constraints surfaced: founder holds a full-time job (~15 focused hrs/week available for PathWarden) and cannot fund an audit pre-revenue. Decisions:

- **Own SOC 2 report reclassified: Cloud phase-2 prerequisite, not a launch prerequisite.** Self-hosted buyers are passing *their* audits — they need customer-side compliance mappings + secure-SDLC evidence (signed releases, SBOM, threat model, CVE policy), not the vendor's report. The report becomes load-bearing when we operate services (witness attestation, Cloud).
- **Readiness goes DIY**: no compliance platform, no consultants; free resources (AICPA TSC, Vanta/Drata academies, strongDM Comply templates) or optionally the PECB Lead SOC 2 Analyst course (~$849 AUD — training only; a SOC 2 report can only ever be issued by a licensed CPA firm, there is no self-certification). Controls stood up alongside the launch gates (heavy overlap) and **operating from launch day**; budget CPA firm shortlisted early and evidence collected to their checklist.
- **Type 1 skipped deliberately** (point-in-time, discounted by buyers, saves a full audit fee). At the **revenue trigger (≥5 customers / ~$36k)**, engage the CPA firm and go **straight to Type 2 with a 3-month observation window** — report mid/late 2027, still meets the L+365 Cloud gate. Audit is thereby self-funding.
- **Timeline re-cut for part-time throughput**: launch target moves to **week of 2026-11-16** (Week 18); descope review Week 8 → **Week 13 (2026-10-16)**; holiday guard — a slip past Week 19 pushes launch to 2027-01-04 rather than into the US holiday dead zone. Pre-launch cash outlay drops to ~$8–15k; year-one non-founder floor to ~$18–30k. Standing rule unchanged: gates never descope; the date is the movable variable.

`launch-plan.md` updated accordingly (header notes the revision).

## 6. License locked: FSL-1.1-ALv2 over BSL (2026-07-12)

Evaluated FSL vs BSL for the self-hosted launch with a later Cloud SaaS push. **Locked: FSL-1.1-ALv2** (Functional Source License 1.1, Apache-2.0 future license). This finalizes the FSL lean in decisions #1 and #3.

- **Why not BSL:** BSL 1.1 prohibits production use by default and restores it via a per-vendor "Additional Use Grant" — the natural grant shape is a usage cap, i.e. the Teleport cliff wearing a different hat, and every prospect's counsel must parse bespoke license text. FSL's fixed, parameter-free text is the license-level enforcement of the no-caps promise: there is nothing to quietly tighten later (a credible-commitment device HashiCorp/Teleport-burned buyers can verify). BSL's brand precedent is contaminated (HashiCorp → OpenTofu fork); FSL's is clean and growing (Sentry, Codecov, Liquibase 2025, the Fair Source consortium).
- **Why the shorter window is fine:** BSL's 4-year exclusivity protects the asset decision #2 already concluded is indefensible (old code without the patch stream). "Every release becomes Apache 2.0 on its second birthday" is a one-sentence, checkable trust claim; the per-version rolling conversion produces a continuously growing Apache tail.
- **Execution requirements** (folded into gate G1): LICENSE = FSL-1.1-ALv2 text; `Cargo.toml` `license = "FSL-1.1-ALv2"` (valid SPDX, crates.io-accepted); **CLA required on external contributions** — without it we lose the unilateral right to run Cloud/offer commercial terms over contributed code; messaging says "fair source / source-available," **never bare "open source"** (FSL is not OSI-approved and the launch audience polices the term).
- FSL does not constrain PathWarden Cloud — the licensor is not bound by its own outbound license.
