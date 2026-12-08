# PathWarden — Launch Plan

*Produced 2026-07-12; revised 2026-07-12 for two surfaced constraints: founder capacity is nights-and-weekends (~15 focused hrs/week around a full-time job), and no pre-revenue cash for audits — SOC 2 re-sequenced to DIY readiness now, audit at a revenue trigger, Type 1 skipped (decision #5 in `business-decisions.md`). Operationalizes `competitive-eval-v1.0.0.md` Part 5, `business-model-pricing-analysis.md`, and `business-decisions.md`. Week 0 = week of 2026-07-13. Launch target: **week of 2026-11-16** (Week 18). The gates are fixed; the date is the movable variable. "L+" dates are relative to actual launch day.*

**How to read this doc:** §1 lists the *gates* — hard release blockers with acceptance criteria; if one slips, launch slips. §2 lists the *wedge items* — differentiation scoped into the launch window with an explicit descope decision point; slipping one weakens the launch story but does not block it. §3–5 are the phased steps. §6 is the post-launch check-in schedule with pre-committed responses, so future evaluation is against criteria set now, not criteria invented after seeing the numbers.

---

## 1. Release gates (hard blockers — all must be ✅ before public release)

| # | Gate | Acceptance criteria | Status 2026-07-12 |
|---|---|---|---|
| G1 | **License executed in-repo** | **FSL-1.1-ALv2** text at repo root (locked, decision #6); per-crate headers; `Cargo.toml` `license = "FSL-1.1-ALv2"` (valid SPDX, crates.io-accepted); **CLA in place before accepting external contributions** (preserves the right to run Cloud and offer commercial terms over contributed code); README carries the no-caps promise ("every capability is and will remain in the open core") and describes the license as **"fair source / source-available; each release converts to Apache 2.0 after two years"** — never bare "open source" | ❌ — Cargo.toml says Apache-2.0, no LICENSE file |
| G2 | **Portfolio license hygiene** | LICENSE files in Agent-Warden, Memphis, Sumer repos; Agent-Warden README/Cargo.toml/env-var naming reconciled; **Memphis AGPL-provenance check on the repowise-derived change-risk model resolved in writing** | ❌ |
| G3 | **IANA PEN** | OID arc on a registered PEN | ✅ — PEN 66208 registered |
| G4 | **Release machinery exercised** | `sbom.sh` + `release-build.sh` wired into CI; one full signed, reproducible release produced end-to-end and verified from a clean machine (checksums reproduce, signature validates, SBOM matches) | ❌ — scripts exist, not in CI, never rehearsed |
| G5 | **Federation admin-op transport** | Crate logic wired into `bins/`/`services/`; ops execute over the tunnel; 2-cluster e2e passes | ❌ — model + fail-closed authz exist, transport unwired |
| G6 | **Agent upgrade apply-loop** | OS-swap apply with fail-safe rollback; e2e covering failed-apply → rollback | ❌ — advertise→verify done, apply missing |
| G7 | **Load/soak numbers + semver policy** | Published relays × sessions × instances on commodity hardware; semver/compat policy doc in `docs/` | ❌ — `scripts/soak.sh` exists; numbers unpublished |
| G8 | **Comparison pages re-verified** | Every competitor cell re-checked within 14 days of publish (specifically: Warpgate RDP/VNC release status, Teleport 19, JumpServer LTS gap); losing cells (❌ DB, desktop, join methods) shown honestly | ❌ |
| G9 | **Pricing published** | Pricing page live with per-user price, $3k floor, volume bands, Enterprise floor, machines-free statement, **and the pricing-change/grandfathering policy** (12-month notice, ≥24-month grandfather) | ❌ |
| G10 | **Accountable-vendor minimum** | Legal entity formed; E&O/cyber insurance bound; security policy + CVE disclosure policy (`SECURITY.md` with response SLAs) published; support contact live | ❌ |
| G11 | **Billing works** | Stripe self-serve annual purchase completes end-to-end (test-mode + one real transaction); invoice + license/entitlement delivery automated | ❌ |

Gate rule: **no launch with an open gate.** A slipped gate moves the launch week; it does not get waived. (Rationale: the brand is "proof, not promises" — an unexercised release path or license drift found by the first auditor is a public trust failure, per competitive eval §4.1.)

---

## 2. Launch-window wedge items (differentiation, descopable with eyes open)

| # | Item | Why pre-launch | Descope decision |
|---|---|---|---|
| W1 | **Agent-Warden ECDSA P-256 signatures + IETF draft alignment** | Small effort; converts the commoditization threat into standard-steering; prerequisite for W2's strongest claim | Week 10 |
| W2 | **Tamper-evident session recordings** (warden-core hash-chaining over recording frames + audit events, offline-verifiable) | **The portfolio moat** — no competitor has it; anchors the launch headline and the JumpServer CVE contrast | Week 13 — descoping this materially weakens launch; treat as near-gate |
| W3 | **MCP-gated access (minimum viable)** — MCP through the proxy, tool-level allow/deny in RBAC, per-tool-call audit, warden evidence emitted | 2026 table stakes (Teleport CE, Hoop, Octelium all ship it); "agents get short-lived certs, per-session MFA, and a tamper-evident trail" is the launch sentence nobody else can say | Week 13 — if descoped, launch messaging must avoid the AI-agent conversation entirely |
| W4 | **Access requests / JIT approval, UI-first** (request → approve → time-boxed cert in console; Slack webhook deferred) | Compliance-buyer must-have; CLI-only in Teleport CE is a named attack line | Week 13 — descopable to fast-follow (v1.0.x) if W2+W3 land |

**Week 13 (2026-10-16) scope review:** any W-item not on track to complete by Week 16 is either descoped (with the messaging consequence recorded) or the launch week moves. Decide explicitly; no silent slips.

---

## 3. Phased plan to launch

### Phase 0 — Paperwork sprint (Weeks 0–2, target complete 2026-07-31)

All cheap, all parallel, all unblock later phases:

1. Execute G1 (FSL-1.1-ALv2 text, headers, Cargo.toml SPDX field, CLA, README promise + fair-source wording) across the PathWarden repo.
2. G2 portfolio sweep: LICENSE files everywhere; Agent-Warden metadata cleanup; **commission the Memphis AGPL-provenance review now** — it has legal lead time and is the sharpest exposure in the portfolio.
3. Form the entity; start insurance quotes; draft `SECURITY.md` + CVE disclosure policy (G10).
4. Draft the pricing page copy and the pricing-change policy (G9) — content only; publishing waits for Phase 4.

### Phase 1 — Engineering closeout (Weeks 1–9, target complete 2026-09-18)

In dependency order:

1. **Federation admin-op transport** (G5) → 2-cluster e2e.
2. **Agent upgrade apply-loop** with rollback (G6).
3. **Wire SBOM + release-build into CI** (G4a).
4. **Full rehearsed signed release** (G4b) — treat as a drill: clean machine, verify reproducibility and signatures as a hostile third party would.
5. **Load/soak harness run + publish numbers; write semver/compat policy** (G7).

Exit criteria: all engineering gates ✅; test count and e2e scenarios green in CI on the release toolchain.

### Phase 2 — Wedge sprints (Weeks 8–16, target complete 2026-11-06; overlaps Phase 1 tail)

1. **Sprint A (Weeks 8–12):** W1 (signatures + IETF alignment) → W2 (recording hash-chaining). W2 lands the launch headline.
2. **Sprint B (Weeks 12–16):** W3 (MCP minimum with warden evidence) → W4 (access-requests UI).
3. **Week 13 scope review** (see §2).

### Phase 3 — Business & trust ramp (Weeks 2–17, parallel with engineering)

1. Insurance bound; support inbox + SLA tooling live (G10).
2. Stripe products, checkout, entitlement delivery; run the end-to-end billing test (G11).
3. **SOC 2 goes DIY-readiness-first; audit fires at a revenue trigger.** No auditor engagement and no compliance-platform subscription pre-launch. Founder self-trains (free: the AICPA Trust Services Criteria, Vanta/Drata academies, strongDM Comply policy templates; optional: PECB Lead SOC 2 Analyst course, ~$849 AUD) and stands up controls *as* the launch gates are built — change management, signed releases, access control, logging, and incident response are shared work between the gates and the control set. Controls and scripted evidence collection must be **operating from launch day** so the observation clock can start on demand. Shortlist the budget CPA firm now and get their control/evidence checklist up front (most provide it free pre-engagement) so evidence is collected to the eventual auditor's expectations. Solo-founder note: expect segregation-of-duties scoping with compensating controls (branch protection requiring green CI, immutable audit logs) — document them from day one. **Trigger: ≥5 paying customers (~$36k) → engage the CPA firm and go straight to Type 2 with a 3-month observation window.** Type 1 is skipped deliberately: it is point-in-time, discounted by sophisticated buyers, and skipping it saves a full audit fee. Target Type 2 report **mid/late 2027**, which still satisfies the L+365 Cloud prerequisite.
4. Assemble the **v1 compliance evidence pack** (what Pro customers actually receive on day one): signed threat model; SOC 2 program description (controls operating since launch, plus the published audit trigger); SBOM + reproducible-build attestation; and **customer-side compliance mappings** — how PathWarden's recording/MFA/short-lived certs satisfy the *buyer's* SOC 2/HIPAA criteria. The mappings need no audit of ours and are the pack's workhorse at launch: self-hosted buyers are passing *their* audits, not inspecting ours. Be explicit that the Type 2 report and pentest join the pack when they exist — sell the artifact honestly or not at all.

### Phase 4 — Launch surface (Weeks 16–18, target complete 2026-11-13)

1. **Comparison pages** published from the verified §1.2 matrix, ❌s included; re-verify volatile cells ≤14 days before publish (G8).
2. **Pricing page + policy** live (G9).
3. **Publish the [Teleport migration guide](docs/migrating-from-teleport.md).** Start with a separate PathWarden cluster, re-author access policies, and test both an allowed and a denied request against the intended service. Keep the source available for rollback. The optional importer helps inventory roles; its output is not proof of effective access.
4. Launch content prepared: announcement post (the story: license betrayal → the cliff → the open-core-with-no-caps answer + tamper-evident evidence), Show HN draft, r/selfhosted + r/devops + lobste.rs posts, demo recording (asciicast playback of a recorded, MFA-gated session is itself the demo).
5. Dry-run the quickstart from nothing on a clean VM — the first-hour experience is the funnel.

### Launch week (Week 18, week of 2026-11-16)

Cut the signed release → publish site/pages → announcement post → Show HN (Tue–Wed morning US) → community posts staggered over the week → respond to every thread same-day for the first two weeks. Founder availability is the launch-week feature — **take PTO from the day job for launch week**; same-day thread responses are not compatible with office hours. Holiday guard: if launch slips past Week 19 (2026-11-23), skip the US holiday dead zone entirely and launch the week of **2027-01-04** — a late-November/December announcement is wasted.

---

## 4. Requirements summary (what must exist on launch day)

- **Product:** all G-gates green; W2 strongly expected; W3/W4 per Week-13 decision.
- **Legal/corporate:** entity, insurance, FSL-1.1-ALv2 executed, CLA in place for external contributions, pricing-change policy published.
- **Trust artifacts (free tier — these are the marketing):** signed reproducible release, SBOM, published load numbers, semver policy, honest comparison matrix, `SECURITY.md`.
- **Commercial:** pricing page, self-serve annual billing, v1 evidence pack deliverable, support SLA operational.
- **Budget through launch:** ~$8–15k (entity/legal ~$5k, insurance ~$3–8k, infra ~$2–5k, optional SOC 2 self-training ~$0.6k; **no compliance platform, no consultants, no auditor pre-launch**). The SOC 2 Type 2 audit fee (~$8–15k at a budget CPA firm) is deferred to the revenue trigger (≥5 customers / ~$36k) and is therefore self-funding; the external pentest defers to ~$150k ARR. DIY readiness cuts the year-one non-founder floor from $30–55k to roughly **$18–30k**, with the audit portion paid out of revenue.

---

## 5. KPI definitions (no phone-home — proxies only)

PathWarden ships no telemetry; a product attacking credential-vault architectures does not phone home. Funnel metrics are therefore proxies, defined once here so check-ins compare like with like:

| Metric | Source | Notes |
|---|---|---|
| **Adoption proxy** | Release-asset downloads (unique), GitHub stars/clones, quickstart page uniques | Composite; watch trend, not absolutes |
| **Serious-eval signal** | Teleport-importer guide traffic, migration-guide traffic, GitHub issues from non-star accounts | The importer is the intent marker |
| **Commercial funnel** | Pricing-page uniques → evidence-pack/support inquiries → checkouts | The only funnel that pays |
| **Paying customers / ARR** | Stripe | The number that matters |
| **Support load** | Hours per Pro account per quarter | Tripwire at ~$150/ACV-thousand (pricing analysis §7) |
| **Trust ledger** | CVEs handled within SLA, releases signed on schedule, SOC 2 milestones (controls operating → trigger fired → Type 2 window → report) | This *is* the product; report it publicly |

---

## 6. Check-in schedule (business progress & success evaluation)

**Operating cadence:** 30-minute weekly review of the §5 dashboard, every Monday from launch. Quarterly competitor-matrix re-verification (the eval warns Warpgate claims have a shelf life of months).

Each check-in has success criteria and a **pre-committed response** — set now so the evaluation can't be rationalized later.

### L+30 — Distribution signal (mid-Dec 2026)

- **Question:** did anyone come?
- **Success:** ≥300 stars; ≥1,500 quickstart uniques; ≥5 organic inbound inquiries (support, pricing, or migration); ≥3 substantive community threads not started by us.
- **If missed:** this is a *reach* problem, not a price or product problem. Response: content/distribution push (migration-story posts, comparison-page SEO, podcast/newsletter outreach, conference CFPs). Explicitly do **not** touch pricing and do **not** start building features.

### L+90 — First-revenue checkpoint (mid-Feb 2027)

- **Question:** does anyone pay?
- **Success:** ≥3 paying Pro customers **or** ≥10 active evaluations with named compliance drivers; SOC 2 controls operating since launch with evidence collection current. **Revenue trigger check:** at 5 paying customers, engage the CPA firm — the Type 2 observation window opens here.
- **If adoption healthy but zero revenue:** conversion blocker — run ≥5 structured interviews with evaluating teams before changing anything; the likely culprits are evidence-pack credibility (no audit report yet — the program description and customer-side mappings must carry the pack until the trigger) or a missing must-have (watch the SAML tripwire).
- **If adoption unhealthy:** repeat L+30 response once more; flag that L+180 becomes a viability check.

### L+180 — Conversion & model check (mid-May 2027)

- **Question:** is the accountability-subscription model converting?
- **Success:** ≥8 customers / ≥$60k ARR run-rate; conversion ≥0.5% of adoption proxy; support load under tripwire; if the revenue trigger has fired, the Type 2 observation window is open or complete.
- **Pre-committed (from pricing analysis §7):** conversion <0.5% *despite healthy adoption* → **pull PathWarden Cloud forward** — ops value converts users the evidence pack doesn't. Do not respond by gating features; the no-caps promise is irrevocable.
- **Viability check:** if adoption is still flat after two distribution pushes (<100 weekly download uniques, no organic threads), the market-gap thesis is in question — pause wedge investment, spend 30 days on direct outreach to 50 target teams, and make a continue/park decision on evidence.

### L+270 — Enterprise & scope check (mid-Aug 2027)

- **Question:** where is the pull coming from?
- Tripwires from pricing analysis §7: 3+ inbound >150-seat prospects in a quarter → raise Enterprise floor to $30k + add per-cluster federation modifier (published). Third prospect blocked on SAML → build SAML **into Community**. Hoop publishes pricing → ship the TCO calculator page.
- v1.1 (Postgres wire-protocol with recording/MFA/certs) should be shipping this quarter per the eval's chosen headline.

### L+365 — Year-one evaluation (Nov 2027)

- **Success (from the financial ladder, pricing analysis §6):** ≥21 customers / ≥$150k ARR → funds SOC 2 recurring + external security audit + founder draw. Type 2 report in hand — the trigger (≥5 customers) plus the 3-month window plus report drafting fits comfortably if the trigger fired by mid-2027; if the trigger itself never fired, that *is* the finding.
- **Cloud go/no-go (phase 2):** requires SOC 2 Type 2 in hand or imminent **and** ≥15 self-hosted customers. Both present → build Cloud (+$6/user/mo) as the 2028 line. Demand present but Type 2 lagging → Cloud waits; the trust bar is not negotiable.
- **Honest bands:** ≥$150k = thesis confirmed, reinvest. $60–150k = viable but slow — diagnose funnel vs conversion, consider the enterprise tilt if that's where pull is. <$60k with flat trajectory = the pre-committed hard conversation: park PathWarden as sustainably-maintained OSS and redirect, or pivot the commercial motion (Cloud-led or enterprise-led). Deciding this by criteria set in 2026 — not by sunk cost in 2027 — is the point of this section.

---

## 7. Risk register (delta from pricing analysis §7)

All §7 risks from `business-model-pricing-analysis.md` carry over with their pre-committed responses (free-rider ceiling, underpricing trap, enterprise pull, Hoop reframe, pricing-trust, SAML). Launch-specific additions:

| Risk | Mitigation |
|---|---|
| Launch-week CVE or embarrassing bug in the signed release | The Phase-1 release drill exists for this; keep a rehearsed hotfix path (patch → re-sign → publish) measured in hours, and treat the first CVE as a trust *opportunity* — handled publicly within SLA, it becomes evidence |
| Teleport 19 (Aug 2026) closes a claimed gap before our pages publish | G8 re-verification window (≤14 days) is the control; keep attack lines structural (the cliff, opaque pricing, license betrayal), not feature-shaped |
| Solo-founder bus factor visible at launch | G10 artifacts + published SLAs + the published SOC 2 audit trigger make accountability legible; never claim scale we don't have — the comparison-page honesty norm applies to ourselves |
| Week-13 scope pressure quietly erodes gates | Gates are unwaivable by rule (§1); only W-items may descope, and only at the Week-13 review, recorded in `business-decisions.md` |
| Founder bandwidth: ~15 hrs/week around a full-time job | The timeline is already cut for part-time throughput; the date moves, the gates never do. If the day job surges (on-call, release crunch), declare the slip at the weekly review — not silently at Week 13 — and apply the holiday guard (§3) |
| DIY SOC 2 evidence doesn't match what the eventual auditor wants | CPA firm shortlisted in Phase 3 with their control/evidence checklist obtained pre-engagement; collect to that checklist from launch day so the 3-month window can open without rework |
