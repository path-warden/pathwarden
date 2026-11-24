# Competitive Evaluation & Pre-Release Differentiation Plan

*Produced 2026-07-10. Unlike the v1.0.0-gameplan matrix (serial recall, flagged unverified), every competitor row here was verified against live sources on 2026-07-10 by parallel research agents; the PathWarden column was audited against the repo the same day. Source URLs are in the per-competitor sections. Companion docs: `v1.0.0-gameplan.md`, `business-decisions.md`.*

---

## Part 1 — Corrected state of play

### 1.1 PathWarden moved more than the gameplan knows

The July-7 gameplan understates the product. Verified in-repo since then: SSH `:3022` with byte-exact recording and live lock-kill; the Kubernetes access service (mTLS + impersonation + relay path, e2e'd); **durable session recording with real web playback** (asciicast v2 renderer in the console); per-role session TTL; **MFA-gated cert issuance** (single-use WebAuthn step-up, `MFAVerified` OID); Kubernetes ServiceAccount JWT delegated join with offline JWKS verification; the Teleport importer (dry-run default, roles applied, 10 resource kinds, nothing silently dropped); docs-as-product (quickstart, admin guide, threat model, vs-Teleport, migration guide); supply-chain hardening (cargo-deny/audit in CI, SBOM + reproducible-build + ES256 signing scripts). Tests: 753 (was 589); e2e: ~18 scenarios (was 14).

**Still genuinely open** (verified absent):
- Federation admin-op *delivery* — the model and fail-closed authorization exist in `crates/federation/src/admin.rs` but nothing in `bins/`/`services/` executes ops over the tunnel.
- Agent upgrade **OS-swap apply-loop** (crate explicitly delegates it to the agent; agent has none) and root→leaf artifact push.
- **IANA PEN**: OID arc `1.3.6.1.4.1.66208` is now a **registered** PEN pathwarden owns (66208) — the breaking-change risk the gameplan flagged is resolved.
- AWS IAM / TPM join; SAML (docs-only bridge); access requests/JIT (enum placeholder); DB proxying; RDP; HSM/KMS.
- `sbom.sh`/`release-build.sh` not wired into CI; no load/soak harness or published numbers; no semver/compat policy doc.

### 1.2 Corrected feature matrix (verified 2026-07-10)

Legend: ✅ solid · 🟡 partial · ❌ absent. Ent = paid tier only.

| Capability | **PathWarden** | Teleport CE / Ent | Octelium | Warpgate | JumpServer CE / EE | Hoop.dev |
|---|---|---|---|---|---|---|
| Identity model | ✅ short-lived certs, CA-native | ✅ certs | 🟡 short-lived tokens; no SSH-CA | ❌ credential vault | ❌ credential vault + rotation | 🟡 validates certs, issuance punted to Vault/Smallstep |
| SSH access | ✅ done (recording + lock-kill) | ✅ | 🟡 proxy w/ stored creds | ✅ | ✅ | ✅ |
| Kubernetes access | ✅ done (impersonation, relay, e2e) | ✅ | ✅ | 🟡 experimental (v0.21) | 🟡 CE basic / EE advanced | ✅ |
| HTTP/TCP apps | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| DB protocol-aware | ❌ | ✅ 14 protocols | ✅ PG+MySQL | 🟡 PG solid, MySQL text-only | ✅ | ✅ ~9 |
| Desktop RDP/VNC | ❌ | ✅ | 🟡 browser RDP (new) | 🟡 merged Jul 5 2026, unreleased | ✅ | ✅ RDP |
| Session recording + playback | ✅ **done** (asciicast + console playback) | ✅ incl. CE | 🟡 recording, **no playback** | ✅ | ✅ (but CVE-2023-42442: replays leaked unauthenticated) | ✅ |
| Per-session MFA | ✅ **done** (WebAuthn step-up in cert) | ✅ **incl. CE** (hardware-key pinning is Ent) | 🟡 session-level re-auth | ❌ (no WebAuthn at all) | 🟡 re-verify for secrets view | ❌ (delegated to IdP) |
| SSO: OIDC | ✅ | ❌ CE (**GitHub only**) / ✅ Ent | ✅ | ✅ | ✅ | ✅ free |
| SSO: SAML | ❌ (documented OIDC-bridge) | Ent only | ✅ | ❌ | ✅ | ✅ free |
| Machine identity + theft-lock | ✅ (generation-counter lockout) | ✅ tbot/SPIFFE | 🟡 | ❌ | ❌ | ❌ |
| Delegated join | 🟡 K8s SA JWT done; secret; no IAM/TPM | ✅ **14 methods** | 🟡 | 🟡 AWS IAM experimental | ❌ | ❌ |
| Federation (root/leaf) | ✅ model+guards; admin transport unwired | ✅ self-hosted (not Cloud) | **EE only** | ❌ | ❌ (asset sync ≠ trust) | ❌ |
| HA / multi-instance | ✅ PG CAS/NOTIFY/leader | ✅ | ✅ K8s-native | ❌ (stateful, SQLite default) | **EE only** | 🟡 |
| Signed auto-upgrade | 🟡 verify/decide done; apply-loop missing | ✅ Managed Updates v2 | ❌ manual | 🟡 image signing only | ❌ | ❌ |
| Access requests / JIT | ❌ (enum placeholder) | 🟡 CE **CLI-only** / ✅ Ent UI+plugins | ❌ (EE roadmap) | ✅ self-serve tickets + approval | **EE only** | ✅ free |
| Data masking (L7) | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ (via external Presidio/GCP-DLP) |
| MCP / AI-agent access | ❌ today | ✅ incl. CE (tool allow/deny, per-call audit) | ✅ (MCP+A2A+AI gateway) | ❌ | ❌ (iframe chatbot only) | ✅ (OAuth 2.1 MCP server) |
| Ephemeral compute | ✅ **Pathways** (firecracker/qemu/kata, e2e'd) | 🟡 "Beams" announced 3/2026 | ❌ | ❌ | ❌ | ❌ |
| Tamper-evident audit/recordings | 🟡 (Agent-Warden integration — see plan) | ❌ | ❌ | ❌ | ❌ | ❌ ("immutable" = managed storage) |
| Supply chain (SBOM/repro/signed) | ✅ (wire into CI) | ✅ | ❌ | ✅ v0.26 | ❌ | ❌ |
| Web console | ✅ | ✅ | **EE only** | ✅ | ✅ | ✅ |

**License/economics row** (the wedge context):
- **Teleport**: AGPL source; since v16 the *binaries* are commercially licensed — free only under 100 employees AND <$10M ARR; Enterprise ≈$50–100k/yr entry, no public pricing; no funding round in 4+ years; CVE-2025-49825 (9.8 auth bypass, Jun 2025).
- **Octelium**: AGPL server / Apache clients + source-available EE (console, multi-region paywalled). Solo founder, no VC, external PRs rejected, zero named production users. 3.9k stars.
- **Warpgate**: Apache-2.0, everything free; donations + €650/mo support contracts. Solo maintainer (Eugeny), 7.3k stars, very fast cadence.
- **JumpServer**: GPLv3 CE (5,000-asset cap) + closed X-Pack EE (HA, multi-tenancy, JIT, SSO packaging). Fit2Cloud (China). 31k stars, CVSS-10 RCE history, 4-month release gap on LTS.
- **Hoop.dev**: **MIT, everything, explicitly no gating**; per-identity contact-sales pricing; YC W21, seed Oct 2025; 752 stars after 4 years.

### 1.3 What this does to the messaging (site is currently safe)

Nothing on pathwarden.net today is contradicted by the research — the stats are repo-sourced and the tagline claims are architectural. But going forward:

- **Never claim** "only Teleport Enterprise has per-session MFA / recording / MCP" — Teleport ships all of those in Community Edition. The Teleport attack is the **100-employee/$10M cliff, GitHub-only CE SSO, CLI-only CE access requests, opaque pricing, and the license betrayal** — not features.
- **The license wedge does not work on Hoop** (fully MIT) and barely on Warpgate (Apache). Against them the wedge is *identity architecture* (they vault credentials / punt cert issuance; we mint short-lived certs), *HA*, *per-session MFA*, and *federation* — plus vendor accountability vs a 752-star YC bet and a solo maintainer.
- **"Warpgate lacks X" claims have a shelf life of months** (they closed K8s, tickets, RDP/VNC, and supply-chain gaps within 9 months). Position on the structural gaps: credential-vault model, no WebAuthn, no HA, no compliance surface, bus factor.
- **The JumpServer attack writes itself**: their own CVE history (unauthenticated session-replay download, CVSS-10 RCE from a low-priv account) is the argument for identity-native + tamper-evident architecture; and they gate HA/JIT/multi-tenancy behind EE, which our open core can undercut.
- **MCP-gated access is 2026 table stakes** — Teleport (CE!), Hoop, and Octelium all ship it. PathWarden currently has no story; see plan.

---

## Part 2 — Per-competitor evaluation (dossier summaries)

### Teleport — the incumbent we displace
**Position**: rebranded "The AI Infrastructure Identity Company"; enterprise-only motion (Nasdaq/DoorDash logos, FedRAMP); ~1 major release/yr now. Agentic Identity Framework is partly shipped (workload identity, MCP access) and partly "not started" (LLM controls, orchestration) — marketing runs ahead of product.
**Strengths**: deepest feature set (14 DB protocols, desktop, 14 join methods, HSM, Managed Updates v2), real enterprise proof, per-session MFA + recording free in CE.
**Exploitable**: the mid-market vacuum is structural, not accidental — they retired the Team plan and priced the 100-emp/$10M cliff deliberately. CE lacks SAML/OIDC (GitHub SSO only) and UI access requests: **the compliance buyer's two must-haves are exactly what's gated**. License-betrayal sentiment persists (76:1 downvoted announcement); CVE-2025-49825 forced self-hosters to scramble; AGPL-vs-binary-license ambiguity irritates legal teams.
**Our line**: "Teleport's architecture, without the cliff." Import their config in one command; publish per-user pricing; OIDC free forever; recording + per-session MFA + federation in the open core.

### Octelium — the broad solo bet
**Strengths**: widest AI/MCP gateway story, CEL+OPA policy, fast cadence, good docs.
**Exploitable**: bus factor of one, PRs rejected, no customers/SOC 2/company substance; web console and multi-cluster are paywalled source-available; no SSH-CA short-lived certs; recording without playback; no JIT; K8s-only install is heavy for SMBs; no signed upgrades.
**Our line**: don't attack publicly (no market presence to displace); win procurement checklists on vendor accountability, playback, federation-in-core, and single-binary install.

### Warpgate — the velocity threat
**Strengths**: Rust single binary like us, zero client software, genuinely free, fast-shipping (K8s, WebSSH, self-serve tickets, RDP/VNC, image signing in 9 months), 7.3k stars.
**Exploitable (structural)**: credential-vault model — no SSH CA, no short-lived certs, no machine identity; **no WebAuthn** (TOTP only); no HA (stateful sessions, SQLite default, sticky-session workarounds); no compliance surface at all; undocumented API; donation economics.
**Our line**: "a bastion stores credentials; PathWarden retires them." Warpgate is the graduation path *into* PathWarden when a team hits HA, WebAuthn, per-session MFA, or an auditor.

### JumpServer — the legacy-PAM foil
**Strengths**: 31k stars, full PAM suite (vault, rotation, RDP/VNC video recording), CyberArk cost-disruption pitch, real enterprise base (APAC).
**Exploitable**: vault-and-rotate worldview is the *cause* of its worst CVEs (leaked stored replays, token exfiltration, CVSS-10 RCE); 4c/8g multi-container Python sprawl vs one Rust binary; HA/JIT/multi-tenancy/SSO-packaging all EE-gated; China-vendor procurement friction for Western compliance buyers; AI story is an iframe chatbot; 4-month LTS release gap.
**Our line**: the compliance page — their CVE history vs our `#![forbid(unsafe_code)]`, 0 stored credentials, SBOM'd supply chain, and (with Agent-Warden) recordings that can't be silently altered or leaked-without-trace.

### Hoop.dev — the AI-gateway flanker
**Strengths**: MIT everything (neutralizes license attacks), data masking moat, broadest DB list after Teleport, MCP server with OAuth 2.1, JIT reviews free, SOC 2 Type II, YC-backed.
**Exploitable**: masking depends on external DLP engines (Presidio deployment or per-query GCP DLP cost/egress); no built-in CA (cert issuance punted to Vault/Smallstep — an entire second system to run); no native or per-session MFA; no federation; weak community gravity (752 stars/4 yrs); positioning confusion documented in their own launch threads; Go+Clojure+sidecar sprawl.
**Our line**: "identity-native vs gateway-in-front-of-credentials." They inspect traffic; we make the credential itself short-lived, MFA-bound, and revocable. Their per-identity contact-sales pricing vs our published prices.

---

## Part 3 — Adjacent-market findings (Agent-Warden, Memphis)

### Agent-Warden: the category is named but not won
Three independent "flight recorder for AI agents" products launched since March 2026 — **none owns the ground**: Vorlon (best-funded, RSA launch) is *not cryptographic* ("immutable" = managed storage); Glacis ($575K) proves guardrails ran but doesn't record complete action history; AIR Blackbox (OSS, solo, ~2-upvote launch) matches our recipe but has no truncation defense and no traction. **Commoditization from below is live**: LiteLLM merged community hash-chain signing, and **IETF draft-sharif-agent-audit-trail-00 (Mar 2026) specifies almost exactly our format** — SHA-256 over RFC 8785 + optional ECDSA P-256, citing EU AI Act Art. 12. The incumbents (Langfuse/LangSmith/Helicone/Arize) offer zero trace tamper-evidence; their "audit logs" cover admin actions only. Regulatory timing: the EU AI Act Digital Omnibus **deferred high-risk logging obligations to Dec 2027/Aug 2028** — the loud 2026 urgency is gone; the live near-term drivers are **FINRA's 2026 report** ("reconstruct the full chain of activity"), HIPAA §164.312(b), NIST AI RMF 1.1, and incident-driven demand.

### Memphis: genuinely unoccupied ground, with known failure modes
Nobody ships what Memphis is: Kiro's EARS is generation-side formatting; spec-kit's "constitution blockers" are LLM-interpreted (probabilistic, and the 2026 CLAUDE.md literature documents instruction-following collapse at scale); the memory category (mem0 $24M, Letta, Zep, Cognee) is 100% fuzzy recall with zero authority semantics; Jama Advisor scores against INCOSE/EARS but is proprietary heavyweight ALM; repowise mines decisions read-only (and Memphis already ports its change-risk model — mind the AGPL provenance). The whitespace: **deterministic offline exit-code gate + typed standards validation + authority semantics + bidirectional code grounding, in one Git-native binary.** Documented adoption killers to design against: spec staleness (worse than no specs), gate fatigue (noisy linters get disabled), and free/bundled competition (spec-kit, Kiro).

---

## Part 4 — The differentiation plan

Ranked within each product. "Gate" = must complete before public release; "Wedge" = differentiation investment; "Defer" = explicitly not now.

### 4.1 Path-Warden

**Gates (release blockers, mostly small):**
1. **IANA PEN registered** — pathwarden owns PEN 66208; the OID `1.3.6.1.4.1.66208` baked into every cert is now on a real registration, so no breaking OID change looms before v1.0.
2. **License executed in-repo**: FSL text at root, per-crate headers, README no-caps promise (Cargo.toml currently says Apache-2.0 with no LICENSE file — the transparency wedge dies if the first auditor look finds license drift).
3. **Wire `sbom.sh` + `release-build.sh` into CI**; exercise one full signed, reproducible release end-to-end (the machinery exists; an unexercised release path is where trust products die publicly).
4. **Finish the two dangling subsystems**: federation admin-op transport (crate logic exists, needs binary wiring + the 2-cluster e2e) and the agent OS-swap apply-loop with fail-safe rollback (advertise→verify already works). Both are "last 15%" items that competitor teardowns *will* find if shipped half-done.
5. **Load/soak numbers + semver/compat policy doc.** Publish relays × sessions × instances on commodity hardware. Every competitor hides this; publishing it is on-brand ("proof, not promises") and costs a weekend of harness work.

**Wedges (ranked by leverage per engineering week):**
6. **Tamper-evident session recordings via Agent-Warden chaining — the portfolio moat.** Hash-chain recording frames and audit events with warden-core (SHA-256/RFC 8785, witness checkpoints), verifiable offline. **No competitor has cryptographically tamper-evident recordings** — and JumpServer's leaked-replay CVE is the sales story. This turns two products into one defensible claim: "the only access proxy whose evidence would survive a hostile audit." Estimated moderate effort: warden-core is a 1-dependency Rust crate; the recording store is already append-only.
7. **MCP-gated access (table stakes + our twist).** Teleport CE, Hoop, and Octelium all ship MCP gateways; arriving without one concedes the 2026 conversation. Build the minimum: MCP server access through the proxy with tool-level allow/deny in RBAC and per-tool-call audit — then differentiate by emitting **Agent-Warden evidence for every agent action through the gateway**. "Agents get access like humans do — short-lived certs, per-session MFA, and a tamper-evident trail" is a sentence nobody else can say.
8. **Access requests / JIT approval (UI-first).** It's free in Hoop, self-serve in Warpgate, EE-gated in JumpServer, and **CLI-only in Teleport CE** — a compliance-buyer must-have we lack entirely. Ship request→approve→time-boxed-cert in the console; Slack webhook can wait.
9. **AWS IAM delegated join** (second join method; the gameplan already ranked it; EC2 fleets are the SMB norm).
10. **Postgres wire-protocol access = v1.1 headliner**, not v1.0. Every competitor has some DB story; ours arrives with recording + per-session MFA + short-lived certs attached, which none of the free tiers combine.

**Defer** (unchanged from gameplan, now evidence-backed): desktop RDP/VNC, data masking (Hoop's lane; their external-DLP dependency is their problem to have), SAML code (keep the documented OIDC-bridge; revisit on the third prospect who blocks on it), HSM/KMS, credential vault (JumpServer's lane — we retire credentials, we don't store them).

### 4.2 Agent-Warden

1. **Implement (and publicly align with) IETF draft-sharif-agent-audit-trail.** The draft is our recipe with no reference ecosystem. Being *the* interoperable implementation — and filing issues/co-authoring — converts a commoditization threat into standard-steering. Cheap: format is nearly identical.
2. **Add optional ECDSA P-256 signatures** (the draft's optional layer; we currently chain but don't sign). Signing closes the "rewrite the whole chain" attack and matches PathWarden's existing ES256 machinery.
3. **Privacy-preserving redaction proofs**: hash-commit to content before redaction so verifiers can prove *what was said* was recorded without storing it. Raised as unsolved in the LiteLLM thread; pairs with our existing 12-detector redaction; directly answers the HIPAA/GDPR "completeness vs minimization" tension. Nobody productizes this.
4. **Compliance mapping packs, re-timed**: lead with **FINRA-2026** ("reconstruct the full chain of activity") and HIPAA §164.312(b); position EU AI Act Art. 12/19 as "ready when Dec 2027 arrives" rather than urgent. AIR Blackbox's 22-control mapping shows the shape; ours ships as verifiable evidence, not a checklist.
5. **The moat is the layer above the chain**: LiteLLM gives hash-chains away, so sell verification workflow — witness-checkpoint hosting/attestation, self-verifying reports, the offline verifier in 5 languages, and the PathWarden integration (#6/#7 above). Keep the chain format open (drives the standard), monetize the evidence lifecycle.
6. **Fix the repo before anyone looks**: README says MIT, Cargo.toml says Apache-2.0, no LICENSE file, placeholder org URL, `AUDITOR_*` env vars vs warden naming. For a product whose pitch is "evidence that survives scrutiny," the repo must survive scrutiny.

### 4.3 Memphis

1. **Attack staleness first — it's the documented category-killer.** Wire the existing bidirectional grounding into the gate: an Accepted artifact whose grounded symbols vanished or changed signature raises a *drift* finding. "Specs that notice when the code left them behind" answers the #1 published SDD failure and nobody else can do it (only Memphis has both the gate and the code intelligence in one binary).
2. **Severity tiers + graduated enforcement** (advisory → warn → block, per rule and per artifact age) to pre-empt gate fatigue — the reason deterministic gates get disabled. The 34 rule codes already exist; this is configuration surface, not new analysis.
3. **Interoperate with the free incumbents rather than fight them**: `memphis import` for Kiro specs (`.kiro/`) and spec-kit constitutions → typed Canon. Their users have already accepted spec-authoring friction; Memphis upsells *enforcement* of specs they already have. Also publish the gate as a GitHub Action (SARIF is already emitted — code-scanning annotations are nearly free).
4. **Positioning discipline**: the claim is "deterministic where everyone else is probabilistic." Kiro hooks and spec-kit constitutions fail exactly when the model ignores instructions — cite the instruction-following-collapse literature, don't just assert it.
5. **License hygiene, urgently**: repo has **no LICENSE file** and the change-risk model is a port of repowise (**AGPL-3.0**) — verify that port's provenance is compatible with the intended BSL *before* the repo goes public; this is currently the sharpest legal exposure in the portfolio.

### 4.4 Sumer

Keep as MIT goodwill/credibility; no pre-release investment beyond a LICENSE file check. It demonstrates range and costs nothing; it is not a business lane.

### 4.5 Portfolio-level moves (the story no competitor can copy)

- **One narrative**: *identity for humans and machines (Path-Warden) + evidence of what agents did (Agent-Warden) + authority over what agents may decide (Memphis)*. Teleport is assembling this across an enterprise price wall (and its agentic framework is partly vapor); Hoop has the gateway but no identity/CA or evidence chain; nobody has the authority layer at all. The integration items (recordings chained by warden-core; MCP gateway emitting warden evidence; Memphis gating the specs that built both) make the products each other's moat.
- **Publish the comparison pages now** — the matrix in §1.2 is verified and honest, including cells where we lose (DB access, desktop, join methods). The transparency wedge demands showing the ❌s; every competitor page hides theirs.
- **Publish per-user pricing** before launch (the anti-Teleport move; Hoop and JumpServer are contact-sales, Teleport is quote-only).
- **Trust artifacts over feature gates** (per `business-decisions.md`): the paid tier leans on hosted/managed, witness-checkpoint attestation, compliance evidence packs, and support SLAs — the things AI can't clone.

---

## Part 5 — Suggested sequence (critical path to public release)

1. **Week 0 paperwork (parallel, all cheap)**: IANA PEN filed · LICENSE files + headers in all four repos · Memphis AGPL-provenance check · Agent-Warden repo naming/metadata cleanup.
2. **Path-Warden closeout**: federation admin transport → upgrade apply-loop → SBOM/release in CI → one rehearsed signed release → load/soak numbers + semver doc.
3. **Wedge sprint 1**: Agent-Warden signatures + IETF alignment (small) → recording hash-chaining in Path-Warden (the portfolio claim).
4. **Wedge sprint 2**: MCP-gated access with warden evidence → access-requests UI.
5. **Launch surface**: verified comparison pages + published pricing + the migration story ("leave Teleport in one command") — then release.
6. **v1.1 headline already chosen**: Postgres wire-protocol access with recording/MFA/certs attached; Memphis drift-gate and importers ship on their own track.

*Re-verify competitor cells marked recent (Warpgate RDP/VNC release status, JumpServer LTS gap, Teleport 19 in August) immediately before publishing any comparison page.*
