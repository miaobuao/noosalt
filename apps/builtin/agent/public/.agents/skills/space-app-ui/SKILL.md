---
name: space-app-ui
description: Design and build polished, accessible, cross-platform Space app UIs using Space Kernel `--ui-*` design tokens, `uiKit` primitives, WebView-safe modern HTML/CSS patterns, and iframe sandbox guardrails. Use when creating, styling, or refining any Space micro-frontend or user-built Space app interface.
---

# Space App UI & Modern Web Craft

Build Space apps that feel native to the host workbench across desktop, mobile, and web WebViews (Chromium, WebView2, WKWebView, and WebKitGTK), using host-synchronized tokens and zero-dependency modern web platform primitives. For `package.json` manifest rules, capabilities, and the `window.spacekernel` SDK, also load `/app/.agents/skills/space-app-dev/SKILL.md`.

## 1. Host Design Tokens & `uiKit` Integration

Declare `"uiKit": true` on surface units in `package.json` to receive the host stylesheet automatically (layered under `@layer spacekernel.base`). Never hardcode light-only hex colors or fixed `px` typography when a semantic token exists.

### Host-Managed Root State
- `data-theme="light" | "dark"` (with `prefers-color-scheme: dark` fallback) updates all `--ui-*` tokens live.
- `data-pointer="coarse"` switches touch devices to larger hit targets (`--ui-touch-min: 2.75rem`, `--ui-bar-height: 3rem`, `--ui-control-radius: 999px`).
- `data-surface-material="translucent"` forces `:root` and `body` to `background: transparent !important` so translucent surfaces stay clean without opaque seam artifacts. Never override `html`/`body` with an opaque background when translucent mode is active.
- `--ui-scale` scales root `font-size: calc(16px * var(--ui-scale, 1))`; use `rem` units so layout and typography scale proportionally with user display density.

### Semantic CSS Variables (`--ui-*`)
| Category | Tokens |
| --- | --- |
| Surfaces | `--ui-bg`, `--ui-surface`, `--ui-surface-low`, `--ui-surface-container`, `--ui-surface-high`, `--ui-surface-highest`, `--ui-surface-recessed`, `--ui-surface-elevated`, `--ui-surface-floating` |
| Ink & Borders | `--ui-ink`, `--ui-muted`, `--ui-outline`, `--ui-outline-variant`, `--ui-border`, `--ui-scrim`, `--ui-highlight-top` |
| Semantic Accents | `--ui-primary` / `--ui-on-primary`, `--ui-primary-container` / `--ui-on-primary-container`, `--ui-secondary-container` / `--ui-on-secondary-container`, `--ui-tertiary-container` / `--ui-on-tertiary-container`, `--ui-error` / `--ui-on-error`, `--ui-error-container` / `--ui-on-error-container`, `--ui-success` |
| Typography | `--ui-font-sans`, `--ui-font-mono`, `--ui-text-xs` (`0.6875rem`), `--ui-text-sm` (`0.8125rem`), `--ui-text-md` (`0.875rem`), `--ui-text-lg` (`1rem`), `--ui-text-xl` (`1.125rem`) |
| Spacing & Shape | `--ui-space-1`..`--ui-space-6` (`0.25rem`..`1.5rem`), `--ui-bar-height`, `--ui-touch-min`, `--ui-radius-xs`..`--ui-radius-xl`, `--ui-radius-pill`, `--ui-control-radius` |
| Elevation & Motion | `--ui-shadow-xs`, `--ui-shadow-sm`, `--ui-shadow-md`, `--ui-shadow-lg`, `--ui-shadow-inset`, `--ui-ease-standard`, `--ui-ease-emphasized`, `--ui-ease-accelerate`, `--ui-ease-spring`, `--ui-duration-fast` (`140ms`), `--ui-duration-medium` (`240ms`) |
| Stage Breakpoints | `--ui-stage-narrow` (`45rem`), `--ui-stage-medium` (`57.5rem`), `--ui-stage-wide` (`80rem`) |

### Built-In Zero-Dependency `uiKit` Classes
For vanilla HTML/CSS/JS Space apps, compose directly with injected classes instead of reinventing controls:
- **Chrome & Containers**: `.ns-bar`, `.ns-card`, `.ns-banner` (`.warn`), `.ns-empty` (`.ns-empty-icon`, `.ns-empty-title`, `.ns-empty-actions`)
- **Controls**: `.ns-btn` (`.ns-btn-primary`, `.ns-btn-tonal`, `.ns-btn-outlined`, `.ns-btn-text`, `.ns-btn-danger`), `.ns-icon-btn` (`.tonal`, `.danger`), `.ns-input`, `.ns-textarea`, `.ns-list-item` (`.active`), `.ns-segmented` + `.ns-seg-btn` (`.active`)
- **Status & Overlays**: `.ns-pill` (`.ns-pill-primary`, `.ns-pill-warn`, `.ns-pill-success`), `.ns-dot-unsaved`, `.ns-modal-backdrop` + `.ns-modal` (`.ns-modal-title`, `.ns-modal-body`, `.ns-modal-actions`)
- **Utilities**: `.ns-mono`, `.ns-muted`, `.ns-truncate`

## 2. Sandbox & CSP Guardrails (Do / Do Not)

Space apps execute inside `<iframe sandbox="allow-scripts">` (never `allow-same-origin`) with strict CSP (`connect-src 'none'`, no `'unsafe-eval'`).

| Avoid (Blocked or Broken in Sandbox) | Use Instead |
| --- | --- |
| `localStorage`, `sessionStorage`, `IndexedDB`, `document.cookie` | `window.spacekernel.vfs` (`/data/*` for synced app state when `vfs:mount(own_data)` is declared, `/var/*` for device-local cache, `/space/*` when `vfs:mount(files)` is declared) |
| Raw `fetch()`, `XMLHttpRequest`, `WebSocket` | `window.spacekernel.http` (when `io:http` is declared) or `vfs` / `/srv` services |
| External CDN fonts, icons, CSS, or scripts | `--ui-font-sans` / `--ui-font-mono`, bundled assets, and inline `<svg>` using `currentColor` |
| `window.history.pushState(...)` path routing | In-memory view state or URL hash (`#...`) |
| Inline `<script>...</script>`, classic `<script src="...">`, `onclick="..."`, `eval()`, `new Function()` | External `<script type="module" src="./...">`, `addEventListener(...)`, and static ES modules |
| Service Workers, Cache API, WebAuthn, Payment Request | Kernel VFS caching and host-mediated capabilities |

## 3. Cross-Platform WebView-Safe Modern HTML & CSS

Prefer native platform primitives that eliminate fragile JavaScript and work reliably across Chromium, WKWebView, WebView2, and WebKitGTK:

### Layout & Responsive Parity
- **Container queries first**: Space apps frequently run in split panes or compact drawers where panel width is much narrower than the window. Wrap adaptive regions with `container-type: inline-size` and respond with `@container (max-width: 34rem) { ... }`.
- **Fluid grids without media-query clutter**: Use `grid-template-columns: repeat(auto-fit, minmax(min(16rem, 100%), 1fr))` and `clamp(...)` for spacing/widths.
- **Overflow discipline**: Set `min-width: 0` and `min-height: 0` on flex/grid children that hold scrollable areas or `.ns-truncate` text so narrow views (`360px`–`390px`) never clip primary actions or trigger horizontal scrollbars.
- **Viewport height**: Use `height: 100%` or `100dvh` instead of `100vh` (avoids mobile keyboard / browser chrome clipping).

### Native Overlays, Disclosure & Forms
- **Modals**: Prefer native `<dialog>` with `dialog.showModal()`, `dialog.close()`, and `::backdrop` (`background: var(--ui-scrim)`). You get top-layer stacking (no `z-index` wars), native `Escape` dismissal, and automatic focus restoration.
- **Disclosures & Accordions**: Use `<details>` + `<summary>` for collapsible panels (and matching `name="..."` attributes for mutually exclusive accordions).
- **Popovers & Menus**: Native `popover="auto"` works across modern engines; for older WebKitGTK compatibility, feature-detect `HTMLElement.prototype.hasOwnProperty("popover")` or fall back cleanly to an anchored container with `Escape` + outside-click dismissal.
- **Background inactivation**: Use the native `inert` attribute when rendering custom overlays so keyboard focus cannot escape behind them.
- **Native form accents**: Style checkboxes, radios, and range sliders with `accent-color: var(--ui-primary)` and pair inputs with `<label for="...">` + semantic `<button type="button|submit">`.

### Modern CSS Without Fragile Hacks
- **Theme-adaptive tints**: Derive soft fills and borders with `color-mix(in srgb, var(--ui-primary) 14%, transparent)` so surfaces automatically look balanced in both light and dark modes.
- **State-driven styling**: Use `:has(...)` (e.g., `.row:has(input:checked)`, `form:has(:invalid)`) and `:focus-visible` (always keep a visible keyboard focus ring using `outline: 2px solid var(--ui-primary); outline-offset: 2px`).
- **Tabular numbers**: Add `font-variant-numeric: tabular-nums` to counters, timers, badges, and numeric columns to prevent jitter during live updates.
- **Feature-gate bleeding-edge APIs**: Do not rely unconditionally on Chrome-first features (`anchor-name`, `position-anchor`, `animation-timeline: scroll()`, `::picker(select)`). Gate them behind `@supports (...)` with a clean fallback layout.

## 4. Visual Restraint, Accessibility & Performance

- **Space-First Restraint**: Keep chrome calm and functional. Eliminate decorative hint cards, multi-level redundant headers, and noisy borders; group related actions along a single primary alignment axis with consistent vertical centering and equal card heights.
- **Iconography**: Use crisp inline SVG icons (`width: 1em; height: 1em; stroke: currentColor; fill: none; stroke-width: 1.75; stroke-linecap: round; stroke-linejoin: round`) marked `aria-hidden="true"`, paired with `aria-label` on icon-only buttons.
- **Motion & Reduced Motion**: Animate only compositor-friendly properties (`transform`, `opacity`) using `--ui-duration-fast` / `--ui-ease-standard`, and disable non-essential motion under `@media (prefers-reduced-motion: reduce)`.
- **Long Lists & Live Updates**: Apply `content-visibility: auto; contain-intrinsic-size: auto 3rem` for moderately long lists (hundreds of items) and virtualize lists of thousands of items. Batch DOM updates instead of interleaving reads (`offsetHeight`/`getBoundingClientRect`) and writes inside loops.
- **Clean Copy**: Keep labels concise and domain-focused; never leak internal protocol names, storage keys, or implementation jargon into user-facing UI text.

## 5. Pre-Ship Self-Check

Before finishing a Space app UI, verify:
1. **Light & Dark**: Readable contrast and crisp borders under both `data-theme="light"` and `data-theme="dark"` (no hardcoded white/black text or backgrounds).
2. **Translucent Surface**: No opaque box seams when `data-surface-material="translucent"` is set.
3. **Narrow & Touch**: Clean layout at `390px` width and comfortable touch targets under `data-pointer="coarse"`, with zero horizontal overflow.
4. **Keyboard & Screen Reader**: Every interactive control is reachable via `Tab`, shows `:focus-visible`, closes overlays on `Escape`, and announces async status updates cleanly (`role="status"` / `aria-live="polite"`).
5. **Sandbox Compliance**: Zero calls to `localStorage`, raw `fetch()`, external CDNs, inline `<script>` blocks, non-module `<script src="...">` tags, or inline HTML event handlers.
