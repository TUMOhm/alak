# Design System — ALAK Operations Console

<!-- impeccable:design-schema 1 -->

## Visual World

**Ink, paper and one seal.** The ALAK logo is black ink, cream paper and a vermilion stamp; the console uses the same three, with a softer ink and paper than the logo because people read it for a whole shift. An operations environment designed for multi-hour SOC analyst shifts, legal compliance auditing, and DevOps deployment tasks—refusing cold GitHub-dark defaults, floating 4-card icon templates, decorative status dots, eyebrows, and modal clutter.

## Color Tokens (`Tum.Siem.Web/src/index.css`)

| Role | Token | Value | Usage |
| :--- | :--- | :--- | :--- |
| Ground | `--bg-ground` | `#151413` | Primary workspace canvas |
| Rail | `--bg-rail` | `#191816` | Left navigation rail, top bar, table headers, modal headers |
| Surface | `--bg-surface` | `#1c1a18` | Primary dispatch surfaces, calibration strips, forms |
| Elevated | `--bg-elevated` | `#211f1c` | Active nav row, hover row, secondary button fill |
| Well | `--bg-well` | `#11100f` | Recessed inputs, inline forensic drawers, code/log wells |
| Border Hairline | `--border-hairline` | `#34302c` | 1px structural rules and table dividers |
| Border Strong | `--border-strong` | `#4f4a43` | Interactive inputs, popover frames, modals |
| Ink Primary | `--ink-primary` | `#e6dfcc` | Warm bone primary copy and tabular figures |
| Ink Secondary | `--ink-secondary` | `#b0a998` | Supporting labels, descriptions, inactive nav items |
| Ink Muted | `--ink-muted` | `#999283` | Column headers, timestamps, metadata keys |
| Dispatch Accent | `--accent-dispatch` | `#f04e14` | Same vermilion as the logo. Primary action (one per view), current selection, focus ring. Never a severity |
| Dispatch Ink | `--accent-dispatch-ink` | `#11100f` | High-contrast ink on `--accent-dispatch` buttons |
| Critical | `--state-critical` | `#f07f92` | Rose red, kept apart from the vermilion accent: critical threats, auth/polling failures, destructive actions |
| Warning | `--state-warning` | `#d6a545` | Degraded/unsynced status, elevated risk, reference tags |
| Verified | `--state-verified` | `#67b38d` | Verified WORM chain custody, active PDPA masking |
| Info | `--state-info` | `#7eaad2` | Category labels, non-critical informational stamps |

## Typography

- **UI & Bilingual Sans:** `IBM Plex Sans Thai`, system sans fallback (`--font-sans`). Used for all headings, navigation, labels, Thai/English copy, and buttons.
- **Tabular Data & Code:** `JetBrains Mono` (`--font-mono`, `.font-tabular` with `font-variant-numeric: tabular-nums`). Reserved strictly for timestamps, EPS/risk numerals, IP addresses, SHA-256 hashes, SQL queries, and YAML rules—never decorative uppercase headings.

## Structural & Component Rules

1. **Continuous Calibration Strips over Floating Cards:** KPI rows use a single hairline-divided container (`dispatch-surface` + `divide-x`), never 4 floating icon-top-right cards.
2. **Inline Inspection First:** Event feeds (`LiveAttackFeed`, `LogExplorerView`) expand forensic payloads and SHA-256 hashes inline inside table rows rather than forcing modal jumps.
3. **Calm Top Bar:** Secondary workflows (`Export Audit`, the guided tour; plus `Attack Simulator`, `Datasets` and `Cyber Range` only on demo/test nodes with `Siem:EnableDemoTools`) live inside the `Operations` menu rather than crowding the `56px` header.
4. **Stamped States (`.stamp`):** Operational states (`VERIFIED`, `CRITICAL`, `DEGRADED`, `UNAVAILABLE`, `OFFLINE`) use crisp 2px-radius bordered monospace stamps instead of decorative pulsing dots.
5. **No Nested Cards or Accent Bars on Rounded Boxes:** Elevation is declared once via `1px` borders; `border-radius` stays sharp (`2px`–`3px`); `:focus-visible` uses `2px solid var(--accent-dispatch)`.
6. **Navigation Selection:** The current page is a raised row with a 2px accent bar on its left edge. Filters and tabs in use are raised neutral surfaces; a filled accent means a primary action.
7. **Counts:** A figure takes a state colour only when it is above zero and needs attention. Plain counts stay in primary ink.
8. **Labels:** Sentence case, no wide tracking. Interface text comes from the locale files, in Thai and English.
9. **Motion:** 120–220ms, opacity and transform only: page fade, menu, mobile drawer, press feedback. Nothing loops except a loading spinner, and `prefers-reduced-motion` turns it off.
