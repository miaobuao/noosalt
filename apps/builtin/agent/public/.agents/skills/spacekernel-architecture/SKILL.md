---
name: spacekernel-architecture
description: Understand Space Kernel's layered architecture, Plan 9 per-process VFS namespace, micro-frontend sandboxed iframe architecture, repository layout, and how to build or modify system and space apps. Use when designing, implementing, or debugging Space Kernel apps, manifests, SDK calls, or workspace layout.
---

# Space Kernel Architecture & Micro-Frontend Guide

## 1. Layered Microkernel Architecture

- **Protocol & Crypto (`protocol-core`)**: Canonical CBOR wire codec, BLAKE3/Ed25519/HPKE/AEAD/Argon2id crypto, FastCDC chunking, and Zstd blob compression.
- **Replica Kernel (`replica-kernel`)**: Pure deterministic state machines for `Identity`, `AccessDomain` (with `parent_domain` cryptographic read isolation), and `CausalObject` (`core.file@1`, `core.dir@1`, `core.log@1`).
- **Node Substrate & Peripheral Drivers (`node-substrate`, `driver-iroh`, `driver-storage`, `driver-keyhost`)**: Single-node transactional storage, GC, retention pins, and domain-agnostic HAL ports.
- **Peer Fabric (`peer-fabric`)**: Event-driven P2P gossip (`RecordPush`, `StateDigest`, `Ephemeral`), authenticated `PeerLink` (`Sync` / `Fetch` / `DurableAck`), blind `Drop` store-and-forward, and ceremony workflows.
- **Space OS & Runtime (`space-os`, `space-vfs`, `space-shell`, `space-shell-wasm`, `sys-apps`)**: Deterministic type projectors, Plan 9 capability VFS (`File | Directory | AppendLog`), general `/srv` services (`sys.domains@1`, `sys.pubsub@1`), process/package runtime, and embedded system apps.
- **Bootstrap & Host Shell (`node-bootstrap`, `host-wasm`, `apps/host`)**: Thin composition root, WebAssembly host bridge, and unified Tauri v2 + SolidJS + Web PWA host shell.

## 2. Plan 9 Per-Process Namespace (VFS)

Every running app process gets an isolated virtual filesystem namespace exposing three universal node kinds (`File`, `Directory`, `AppendLog`):

| Mount Path | Access | Purpose |
| --- | --- | --- |
| `/app` | Read-only (package tree) | The running app's own package bundle (`package.json`, `index.html`, `assets/*`, and bundled read-only assets such as `/app/.agents/skills/<name>/SKILL.md`). |
| `/sys` | Read-only (memory FS) | Embedded client bootstrap bundle: `/sys/sdk/` (`spacekernel.js`, `loader.js`, `ui.css`) and `/sys/apps/<app-id>/`. |
| `/local` | Read-only (local device) | Device-local metadata mirror (mounted only for Home-scoped processes holding `vfs:local`). |
| `/space` | Explicit RO or RW | Active collaborative Space files, directories, and append-only logs (and `/domains/<domainHex>` for authorized child `AccessDomain`s). |
| `/spaces/<hex>` | Explicit RO or RW | Per-Space partition slices (`files`, `data`, `apps`, `etc/members`, or full 5-partition `root`) granted via `vfs:mount` with `scope: "all_spaces"`. |
| `/data` | Read-Write (App Domain Data) | App-private encrypted domain partition (`data/<packageKey>`), mounted only when the unit declares `vfs:mount` with `node: "own_data"`. For Home-scoped apps like Agent, synced end-to-end encrypted across the user's devices via Personal Home (`/data/sessions/*.jsonl`, `/data/extensions/*.js`, `/data/skills/*/SKILL.md`). Structurally isolated from `/etc/*` and other packages. |
| `/open/<handle>` | Explicit RO or RW | Space folders/files explicitly granted to the process via file open or `portal.pick`. In Agent, workspace tools (`read`, `write`, `edit`, `bash`) operate on mounted `/open/*` folders and automatic scratch folders under `/(data\|var)/scratch/*`. |
| `/var` | Read-Write (local device) | Device-local cache and scratch storage (never synced). |
| `/dev` | Virtual | Process metadata & virtual device nodes. |

## 3. Micro-Frontend Sandbox & Security Invariants

- All apps execute inside `<iframe sandbox="allow-scripts">` (NEVER `allow-same-origin`).
- Strict CSP (`connect-src 'none'`, no `'unsafe-eval'`) blocks direct outbound `fetch()` or `eval()` from sandboxed apps.
- Communication with the Host flows exclusively over a single bound `MessagePort` on Web (or an authenticated per-PID loopback origin on Native) via `window.spacekernel` / `@spacekernel/sdk`.
- **General `/srv` capability services**: Apps build domain-specific protocols (chat, collaborative CRDT bundles, presence) purely in user-space over `api.vfs` (`File`, `Directory`, `AppendLog`), `sys.domains@1` (child encrypted domains), and `sys.pubsub@1` (VFS watch & ephemeral gossip).
- **Host-managed HTTP boundary**: Outbound HTTP requests flow through the capability-gated `io:http` Host proxy (`api.http`).

## 4. Repository Directory Map

- `crates/protocol-core` & `crates/replica-kernel` — Wire/crypto primitives & pure causal state machines.
- `crates/node-substrate`, `crates/driver-iroh`, `crates/driver-storage`, `crates/driver-keyhost` — Durable node engine & peripheral HAL drivers.
- `crates/peer-fabric` — Gossip, PeerLink sync/fetch, blind Drop, ceremonies.
- `crates/space-vfs`, `crates/space-shell`, `crates/space-shell-wasm`, `crates/space-os` — Plan 9 VFS, shell, type projectors, process/package runtime, and general `/srv` bus.
- `crates/node-bootstrap` & `crates/host-wasm` — Thin composition root and minimal WebAssembly host bridge.
- `crates/sys-apps` — Embedded `/sys` assets crate (`build.rs` embeds `dist/**` into the client binary/WASM).
- `packages/` — Shared TypeScript/JS workspace packages (`@spacekernel/sdk`, `@spacekernel/sdk-solid`, `@spacekernel/ui`, `@spacekernel/editor-core`, `@spacekernel/board`).
- `apps/builtin/<slug>` — Built-in system micro-frontends (`workbench`, `files`, `text-editor`, `markdown`, `members`, `app-store`, `terminal`, `agent`, `chat`, `settings`), each declaring its runtime package ID via `package.json#name` and built via Vite (`@spacekernel/sdk/vite`).
- `apps/host` — Unified Tauri v2 + SolidJS Desktop/Mobile/Web PWA Host shell, theme tokens (`--ui-*`), generic Host HTTP proxy (`io:http`), standalone app stage, and trusted top-layer `<dialog>` host modals.

## 5. Creating or Packaging a Space Kernel App

- **User-authored Space apps (developed inside Agent or Space `/apps/<app-id>`)**: Read `/app/.agents/skills/space-app-dev/SKILL.md` and `/app/.agents/skills/space-app-ui/SKILL.md` first. Build zero-build static packages (`package.json`, `index.html`, `<script type="module" src="./assets/main.js">`, `assets/style.css`, safe static `assets/icon.svg`) using the host-injected `window.spacekernel` global directly (no Vite/Node bundler, no inline `<script>`, no bare `@spacekernel/sdk` imports).
- **Repository built-in system apps (`apps/builtin/<slug>`)**: Compiled into `/sys/apps/<app-id>` during client builds using `vite.config.mjs` with `defineSpaceAppConfig()` from `@spacekernel/sdk/vite`.
- **Shared manifest contract**: Every app uses `package.json` (`name` matching directory name in reverse-DNS, SemVer `version`, `spaceApp: { schemaVersion: 1, displayName: { en, ... }, description?, icon, units | entry, capabilities }`), consumes Host `--ui-*` design tokens so Light/Dark themes stay synchronized automatically, and installs from `/spaces/<hex>/data/apps/<app-id>` (under `ManagersOnly` write policy) or `/sys/apps/<app-id>`.
