# Design System: TryTry — Edge Policy Firewall & Human Approval Gate

## 1. Visual Theme & Atmosphere
A Swiss architectural, daylight-first technical security instrument — calm, tactile, and unmistakably human-crafted, inspired by Braun industrial hardware, Dieter Rams schematics, and Stripe Press engineering monographs. Density: Balanced editorial precision (5/10). Variance: Asymmetric offset architectural grid (8/10). Motion: Restrained tactile mechanical detents (4/10). Zero dark-mode neon SaaS clichés.

## 2. Color Palette & Roles
- **Drafting Paper Canvas** (#F5F3EE) — Primary full-page background surface, warm architectural alabaster
- **Archival White Surface** (#FFFFFF) — Elevated interactive console panes, live code specimens, input fields
- **Stone Drafting Tint** (#EAE6DD) — Secondary alternating editorial bands, recessed code headers, tag backgrounds
- **Obsidian Graphite Ink** (#15171A) — Primary headings, body emphasis, primary solid structural dividers (never pure black #000000)
- **Architectural Pewter** (#596069) — Secondary descriptions, technical annotations, metadata labels
- **Hairline Rule** (#D8D3C8) — 1px structural grid lines, section dividers, ledger row borders
- **Signal Vermilion** (#C43D2B) — Singular primary accent (saturation below 70%) reserved strictly for the primary call-to-action button, active focus states, and human VETO / safety interlock indicators

## 3. Typography Rules
- **Display (Editorial Headlines only):** Instrument Serif — Tight negative tracking (-0.025em), calm editorial authority, weight-and-scale contrast without shouting. Strictly omitted inside the software console workbench.
- **UI & Body:** Outfit — Crisp geometric grotesque, relaxed 1.6 line-height, maximum 65ch line length for prose, clean medium weight for navigation and controls.
- **Technical & Telemetry:** JetBrains Mono — Strictly for HTTP endpoints, rule IDs (RULE-SEC-001), JSON payloads, HMAC-SHA256 digests, and console verdict badges.
- **Banned:** Inter, Roboto, generic system serifs (Times New Roman, Georgia).

## 4. Component Stylings
- **Buttons:** Crisp architectural corners (4px radius), flat fill with zero outer glow. Primary CTA uses Signal Vermilion (#C43D2B) with pure white text and a subtle tactile -1px active press; secondary buttons use crisp 1px Obsidian Graphite (#15171A) hairline outline on transparent canvas.
- **Containers & Dividers:** Prefer open negative space and razor-sharp 1px Hairline Rules (#D8D3C8) over heavy drop-shadow boxes. Interactive code specimens and console workbenches sit on crisp Archival White (#FFFFFF) plates framed by 1px borders and subtle warm ambient tint shadow.
- **Verdict Stamps:** Rectangular monospace stamps with 1px crisp borders (deep forest ink for ALLOW, warm ochre for REQUIRE_APPROVAL, Signal Vermilion for BLOCK/VETO).
- **Inputs & Forms:** Crisp top-aligned labels in Outfit medium, Archival White (#FFFFFF) fields with 1px #C8C2B5 borders, Signal Vermilion (#C43D2B) focus outline, clear inline error text below.

## 5. Layout Principles
- 12-column CSS Grid contained at 1320px max-width with visible architectural margin discipline.
- Asymmetric 7:5 Hero split: left editorial headline + concise thesis + singular primary CTA; right Archival White live edge-gate specimen card showing a real reproducible HTTP evaluation call and response.
- Zero generic 3-equal-column feature boxes or 3-equal-column pricing cards: use asymmetric 2-column numbered capability plates (01–04) separated by top hairline rules, and a crisp architectural horizontal pricing ledger table.
- Strict mobile collapse below 768px to single column with zero horizontal overflow and minimum 44px touch targets.

## 6. Motion & Interaction
- Crisp mechanical transitions (150ms cubic-bezier(0.22, 1, 0.36, 1)) animating transform and opacity exclusively.
- Subtle live status pulse dot on the active Cloudflare Edge connection indicator; no distracting parallax, spinners, or floating blobs.

## 7. Anti-Patterns (Strictly Banned)
- No dark-mode neon purple/emerald/orange AI SaaS templates
- No emojis anywhere in UI or copy
- No Inter font, no pure black (#000000), no outer glow shadows, no gradient headline text
- No 3-equal-column card rows or centered generic SaaS heroes
- No fabricated metrics, fake uptime percentages (e.g. 99.99%), fake customer logos, or AI buzzwords ("Elevate", "Seamless", "Unleash", "Next-Gen")
- No placeholder company names ("Acme", "Nexus") or filler prompts ("Scroll to explore")
