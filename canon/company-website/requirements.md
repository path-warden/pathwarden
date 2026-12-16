---
schema_version: 1
id: OKF-SRHYP29ETAE5
type: requirement
---

# Requirements Document

## Problem

Path Warden ships four distinct products — **Path-Warden** (certificate-based zero-trust access
proxy), **Agent-Warden** (tamper-evident audit trails for AI agents), **Memphis** (an enforceable
authority layer for AI coding agents), and **Sumer** (a text-summarization library) — but has no
unified public web presence. Prospective users, security/compliance buyers, and evaluators have
nowhere to understand the company's positioning or navigate to each product.

This feature delivers a **static, statically-hosted marketing website**: one corporate landing page
that carries Path Warden's messaging and an overview of the four offerings, plus four focused product
pages. The visual language draws on the clean, technical, data-forward styling of
[lv1.sh](https://lv1.sh/) and [repowise.dev](https://www.repowise.dev/) — including repowise's pattern
of pairing prose descriptions with quantified "by the numbers" data blocks — rendered in a **cream
white** base with **hunter-green** primary accents and a **dark burnt-orange** secondary accent.

The company's differentiator (per the internal business-decisions record) is **transparency and trust**, so the site
is itself a trust artifact: every quantified claim on it SHALL be real and verifiable against the
product repositories. No inflated metrics, no vaporware.

### Target audiences (personas)

1. **Security / compliance buyer** (SMB & mid-market) evaluating Path-Warden as a transparent,
   no-caps-license alternative to Teleport.
2. **Platform / DevOps engineer** evaluating the access proxy (Path-Warden) or agent audit tooling.
3. **AI / ML engineer or engineering leader** evaluating agent governance (Memphis) or agent
   auditability (Agent-Warden).
4. **Open-source developer** looking for a specific utility (Sumer, or any product's source/docs).
5. **Investor / partner / press** seeking a credible corporate overview.

### Scope priorities

- **Must have (MVP):** landing page; four product pages; a shared, on-brand design system; responsive
  layout; baseline accessibility; fast static delivery; honest/verified content; working navigation
  and outbound links (GitHub/docs); a build+deploy path.
- **Should have:** SEO & social-share metadata; a primary call-to-action per page (contact / mailing
  list / GitHub); light/keyboard-accessible interactive polish; privacy-respecting analytics.
- **Nice to have:** dark-mode variant; blog/changelog scaffold; animated data visualizations;
  newsletter signup backend.

## Requirements

### Requirement 1 — Corporate landing page

#### User Story: As a first-time visitor, I want a landing page that explains what Path Warden is and what it offers, so that I can quickly understand the company and choose which product to explore.

#### Acceptance Criteria

[REQ-001] WHEN a visitor loads the site root (`/`) THEN the system SHALL render a landing page containing a hero section with the Path Warden name, a one-line positioning statement, and a primary call-to-action.
[REQ-002] WHEN the landing page renders THEN the system SHALL present an offerings section with exactly four cards — Path-Warden, Agent-Warden, Memphis, and Sumer — each showing the product name, a one-sentence description, and a link to that product's page.
[REQ-003] WHEN a visitor activates any offering card or its link THEN the system SHALL navigate to the corresponding product page.
[REQ-004] WHEN the landing page renders THEN the system SHALL include a corporate-messaging section that communicates the company's transparency-and-trust positioning without making unverifiable claims.
[REQ-005] IF the viewport width is below the mobile breakpoint THEN the system SHALL stack the offering cards vertically while preserving all content and links.

### Requirement 2 — Focused product pages

#### User Story: As an evaluator of a specific product, I want a dedicated page for it, so that I can understand its purpose, capabilities, and supporting facts in depth.

#### Acceptance Criteria

[REQ-006] WHEN a visitor navigates to `/path-warden`, `/agent-warden`, `/memphis`, or `/sumer` THEN the system SHALL render a dedicated page for that product.
[REQ-007] WHEN a product page renders THEN the system SHALL include a hero with the product name, a concise value proposition, and at least one call-to-action such as a source-repository or documentation link.
[REQ-008] WHEN a product page renders THEN the system SHALL present a capabilities section structured as description blocks paired with supporting detail, in the style of repowise.dev.
[REQ-009] WHEN a product page renders THEN the system SHALL include a by-the-numbers data block of quantified, verifiable facts specific to that product per Requirement 3.
[REQ-010] WHEN a product page renders THEN the system SHALL provide navigation back to the landing page and to the other three product pages.
[REQ-011] IF a product page references an external resource such as GitHub or documentation THEN the system SHALL open it via a correctly-formed link, and external links SHALL carry `rel="noopener"`.

### Requirement 3 — Verifiable, product-accurate content

#### User Story: As a security-minded buyer, I want the site's claims to be truthful and checkable, so that I can trust the vendor before trusting the software.

#### Acceptance Criteria

[REQ-012] WHEN any quantified metric is displayed for a product THEN the metric SHALL be traceable to a fact in that product's repository (README, ARCHITECTURE, test counts, supported languages or algorithms, or license) and SHALL NOT be fabricated or misleadingly rounded up.
[REQ-013] WHEN Path-Warden content is authored THEN it SHALL accurately describe certificate-based identity, single-port ALPN ingress, outbound-only reverse tunnels for firewalled resources, short-lived credentials, deny-by-default RBAC, and its open-source transparency posture.
[REQ-014] WHEN Agent-Warden content is authored THEN it SHALL accurately describe tamper-evident hash-chained records (SHA-256, RFC 8785 canonicalization), sensitive-data redaction, chain verification, witness checkpoints, its five language bindings, and the drop-in audit proxy.
[REQ-015] WHEN Memphis content is authored THEN it SHALL accurately describe Canon as an enforceable authority layer, the five Canon artifact types, the deterministic offline gate, MCP delivery, and the structural code-intelligence operations.
[REQ-016] WHEN Sumer content is authored THEN it SHALL accurately describe it as a Go summarization library and CLI, its nine supported algorithms, and its evaluation framework.
[REQ-017] IF a product's license is stated THEN it SHALL match the license declared in that product's repository.

### Requirement 4 — Cohesive on-brand design system

#### User Story: As any visitor, I want the site to look like one coherent, professional product, so that it reads as a credible company rather than four disconnected pages.

#### Acceptance Criteria

[REQ-018] WHEN any page renders THEN the system SHALL apply a shared design system with a cream-white base background, hunter-green as the primary accent, and dark burnt-orange as the secondary accent, defined as reusable design tokens such as CSS custom properties.
[REQ-019] WHEN any page renders THEN the system SHALL use a consistent typographic scale, spacing system, and shared components (header, footer, buttons, cards, data blocks) across the landing and product pages.
[REQ-020] WHEN interactive elements such as links, buttons, and cards receive hover or focus THEN the system SHALL apply consistent, visible state styling using the accent palette.
[REQ-021] WHEN the design tokens are defined THEN the color pairings used for text on backgrounds SHALL meet the contrast threshold in Requirement 6.

### Requirement 5 — Navigation and information architecture

#### User Story: As a visitor, I want consistent navigation, so that I can move between the landing page and any product page from anywhere on the site.

#### Acceptance Criteria

[REQ-022] WHEN any page renders THEN the system SHALL display a persistent site header linking to the landing page and to each of the four product pages.
[REQ-023] WHEN any page renders THEN the system SHALL display a footer containing the company identity, links to each product's source repository, and any legal or contact links.
[REQ-024] WHEN a visitor is on a given product page THEN the header SHALL indicate the active page.
[REQ-025] WHEN a visitor requests a path that does not exist THEN the system SHALL serve a styled 404 page with navigation back to the landing page.

### Requirement 6 — Accessibility

#### User Story: As a visitor using assistive technology or a keyboard, I want the site to be accessible, so that I can consume all content regardless of ability.

#### Acceptance Criteria

[REQ-026] WHEN any page renders THEN body text and its background SHALL meet WCAG 2.1 AA contrast, at least 4.5:1 for normal text and at least 3:1 for large text and meaningful non-text UI.
[REQ-027] WHEN a visitor navigates by keyboard THEN all interactive elements SHALL be reachable in a logical order and SHALL show a visible focus indicator.
[REQ-028] WHEN a page contains images or icons that convey meaning THEN the system SHALL provide text alternatives, and decorative graphics SHALL be marked as decorative.
[REQ-029] WHEN a page is structured THEN it SHALL use semantic landmarks and a single correct heading hierarchy with one `h1` per page.

### Requirement 7 — Responsive layout

#### User Story: As a mobile or tablet visitor, I want the site to adapt to my screen, so that it is readable and usable on any device.

#### Acceptance Criteria

[REQ-030] WHEN a page is viewed at mobile, tablet, or desktop widths THEN the system SHALL present a layout with no horizontal overflow and legible text at each breakpoint.
[REQ-031] WHEN multi-column sections such as the offering grid, feature blocks, and data blocks are viewed below their breakpoint THEN the system SHALL reflow them into a single readable column.
[REQ-032] WHEN the site header is viewed on a narrow viewport THEN the system SHALL present a usable navigation affordance such as a collapsible menu that exposes all nav links.

### Requirement 8 — Performance and static delivery

#### User Story: As a visitor on any connection, I want pages to load quickly, so that the site feels as fast and lean as the products it sells.

#### Acceptance Criteria

[REQ-033] WHEN the site is built THEN the system SHALL produce static, self-contained deployable assets that require no server-side runtime to serve a page.
[REQ-034] WHEN a page loads THEN it SHALL render meaningful content without depending on large blocking client-side scripts, and non-critical assets SHALL NOT block first paint.
[REQ-035] WHEN fonts, images, and other assets are included THEN they SHALL be optimized, appropriately sized, and compressed for web delivery.

### Requirement 9 — SEO and social sharing

#### User Story: As a growth stakeholder, I want each page to be discoverable and to preview well when shared, so that the site can attract and convert visitors.

#### Acceptance Criteria

[REQ-036] WHEN any page renders THEN the system SHALL include a unique, descriptive title element and meta description relevant to that page.
[REQ-037] WHEN any page is shared to a platform that reads Open Graph or Twitter Card metadata THEN the system SHALL provide title, description, and image tags producing a correct preview.
[REQ-038] WHEN the site is built THEN it SHALL include a `sitemap.xml` and a `robots.txt`, and each page SHALL expose a canonical URL.

### Requirement 10 — Call-to-action and conversion paths

#### User Story: As an interested visitor, I want a clear next step on every page, so that I can act on my interest by trying a product, reading docs, or getting in touch.

#### Acceptance Criteria

[REQ-039] WHEN the landing page renders THEN it SHALL present at least one primary call-to-action such as contact or explore-products.
[REQ-040] WHEN a product page renders THEN it SHALL present at least one product-specific call-to-action linking to that product's source repository or documentation.
[REQ-041] WHEN a call-to-action requires contact THEN the system SHALL provide a working mechanism such as a mailto link or form and SHALL clearly state what happens after the visitor acts.

### Requirement 11 — Build, configuration, and deployment

#### User Story: As the maintainer, I want the site to build and deploy reproducibly, so that content updates are low-friction and the site stays live.

#### Acceptance Criteria

[REQ-042] WHEN a developer runs the documented build command from a clean checkout THEN the system SHALL produce the deployable static output without manual steps beyond installing declared dependencies.
[REQ-043] WHEN product content changes THEN the system SHALL allow updating it in a single clearly-located place per product without duplicating shared layout.
[REQ-044] WHEN the build completes THEN the output SHALL be deployable to a static host, and the repository SHALL document the deploy target and command.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

- The site is content-static (no user accounts, no authenticated areas, no database).
- Real per-product metrics will be sourced from each repository at authoring time; where a repo lacks
  a needed figure, the copy will omit it rather than invent one.
- Product source repositories are or will be reachable at public URLs for the outbound links; if a
  repo is not yet public, its link target will be confirmed during design.
- The four products are the initial set; the architecture SHALL NOT preclude adding a fifth later.

