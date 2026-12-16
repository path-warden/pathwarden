# Security Policy

PathWarden is infrastructure for privileged access, so we treat security reports as the highest
priority. Thank you for helping keep PathWarden and its users safe.

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a security vulnerability**, and do not
disclose it publicly until we have coordinated a fix.

Report privately through **GitHub's private vulnerability reporting**:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability** (this opens a private GitHub Security Advisory visible only to you
   and the maintainers).
3. Fill in the details below.

A private advisory keeps the report confidential while we work, lets us collaborate with you on the fix,
and can be used to request a CVE and publish the advisory once a fix ships. Reporting requires a GitHub
account.

### What to include

- The affected version or commit (`git rev-parse HEAD`, or the release tag).
- The component and configuration (e.g. SSH service, tunnel relay, Kube proxy, agent upgrade path).
- Reproduction steps or a proof of concept.
- The impact you believe it has (what an attacker gains, and any preconditions).
- Any suggested remediation, if you have one.

## Our commitment (coordinated disclosure)

- **Acknowledgement** within **3 business days** of your report.
- **Initial assessment** — severity (CVSS) and whether we can reproduce it — within **10 business
  days**.
- **Coordinated disclosure**: we aim to release a fix and publish the advisory within **90 days** of the
  report. We will keep you updated on progress and coordinate the disclosure date with you. Actively
  exploited or critical issues are handled on an accelerated timeline.
- **Credit**: with your permission, we credit reporters in the published advisory. We do not require you
  to keep the issue secret indefinitely — the 90-day window is a target, not a gag.

## Supported versions

Security fixes are issued for the **latest release of the current MAJOR** version. Because agents may
trail the cluster by at most one MINOR within the same MAJOR (see
[`docs/reference/versioning-and-skew.md`](docs/reference/versioning-and-skew.md)), operators should stay within that supported skew window to
receive fixes. Older MINOR lines within the window may receive backported fixes at our discretion;
versions outside the skew window, and releases across a MAJOR boundary, are not guaranteed security
support — upgrade to a supported version first.

| Version | Security fixes |
|---|---|
| Latest release of the current MAJOR | ✅ Yes |
| Prior MINOR within the skew window (≤ 1 MINOR behind, same MAJOR) | ⚠️ Backports at our discretion |
| Outside the skew window / prior MAJOR | ❌ Upgrade first |

Downgrades are not a supported remediation path (the upgrade subsystem is forward-only within a MAJOR);
the fix for a vulnerability is always to move **forward** to a patched release.

## Browser admin and remediation cutover

The browser surface is served through the proxy's TLS ingress. `GET /web/login` serves the SPA
document; it is not an authenticated operation. Local login is `POST /web/auth/login` with JSON
credentials and returns `204` with a server-validated `pathward_session` cookie. The authenticated
API bootstrap is `GET /admin/v1/session`; the console API is available only when the restored
`proxy.admin_ui_enabled` setting is true. `PATHWARD_PROXY_ADMIN_UI_ENABLED` overrides YAML in the
startup base; accepted staged configuration is restored over that base. `POST /web/auth/logout`
revokes the session server-side and returns `204`.

Security remediation is a coordinated stopped-admission cutover, not a compatible restart or a
rolling mixed-version deployment. Operators must quiesce ingress and old writers/signers, apply
the durable migration, activate the generation/configuration fence with the expected prior
fingerprint, and verify denial for every pre-cutover browser session during that first migration
activation before opening admissions. Generation activation is idempotent; reapplying an already
modern policy or restarting does not invalidate modern sessions. Rollback MUST NOT re-enable the
vulnerable authority path; an uncertain operation retains its original operation identity for
recovery.

Session revocation and security audit are authoritative security controls. Transcript/session
recording is a separate evidence concern: default best-effort recording MUST NOT be represented as
accepted security audit, while strict recording is an explicit operator choice. Public ingress and
host-isolation qualification remain closed/deferred until their approved qualification gates pass;
loopback or mock checks do not establish those results.

## Scope

In scope: the PathWarden source in this repository — the server, CLI/admin API, agents (relay,
connector, host), the SSH/tunnel/Kube/app access paths, session recording and audit, the join and CA
subsystems, and the signed-release / upgrade supply chain.

Out of scope: vulnerabilities in third-party dependencies (report those upstream, though we welcome a
heads-up), issues requiring a compromised host or physical access already inside the trust boundary,
and findings against deployments you are not authorized to test.

## Safe harbor

We consider good-faith security research conducted in accordance with this policy to be authorized. We
will not pursue or support legal action against researchers who:

- make a good-faith effort to avoid privacy violations, data destruction, and service disruption;
- test only against systems they own or are explicitly authorized to test (not other operators'
  deployments); and
- report promptly and give us reasonable time to remediate before public disclosure.

If in doubt about whether an action is authorized, ask in the private advisory before proceeding.
