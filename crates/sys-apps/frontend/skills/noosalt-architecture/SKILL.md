---
name: noosalt-architecture
description: Understand Noosalt's Plan 9 per-process VFS namespace, micro-frontend sandboxed iframe architecture, repository layout, and how to build or modify system and space apps. Use when designing, implementing, or debugging Noosalt apps, manifests, SDK calls, or workspace layout.
---

# Noosalt Architecture & Micro-Frontend Guide

## 1. Plan 9 Per-Process Namespace (VFS)

Every running app process gets an isolated virtual filesystem namespace:

| Mount Path | Access | Purpose |
| --- | --- | --- |
| `/sys` | Read-only (memory FS) | Embedded client bootstrap bundle: `/sys/sdk/` (`noosalt.js`, `loader.js`, `ui.css`), `/sys/apps/<app-id>/`, and `/sys/skills/<name>/SKILL.md`. |
| `/home` | Read-Write (E2EE Personal Space) | Synced end-to-end encrypted across the user's devices: `/home/sessions/*.jsonl`, `/home/extensions/*.js`, `/home/skills/*/SKILL.md`. Structurally isolated from `/etc/noosalt/*` credentials. |
| `/ctx/<space-slug>` | Explicit RO or RW | Collaborative Spaces explicitly mounted by the user into Agent context. All workspace reads/writes/edits/bash are strictly jailed inside `/ctx/*`. |
| `/var` | Read-Write (local device) | Device-local cache and scratch storage (never synced). |
| `/dev` | Virtual | Process metadata & virtual device nodes. |

## 2. Micro-Frontend Sandbox & Security Invariants

- All apps execute inside `<iframe sandbox="allow-scripts">` (NEVER `allow-same-origin`).
- Strict CSP (`connect-src 'none'`, no `'unsafe-eval'`) blocks direct outbound `fetch()` or `eval()` from sandboxed apps.
- Communication with the Flutter Host flows exclusively over a single bound `MessagePort` (`window.noosalt` / `@noosalt/sdk`).
- **Host-managed HTTP boundary**: Outbound HTTP requests flow through the capability-gated `com.noosalt.net@1:http` Host proxy (`api.http`). Agent's own AI provider configs and Remote MCP servers live E2EE-encrypted inside its isolated `/home/config/` VFS namespace.

## 3. Repository Directory Map

- `crates/space-vfs` & `crates/space-vfs-adapters` — Plan 9 VFS trait, namespace router, Space/Local/Memory backends.
- `crates/space-apps` — Process manager, app manifests (`schema_version = 1`), capabilities, E2EE Personal Space & Space mounts.
- `crates/client-core` — Multi-account client runtime, P2P sync orchestration, host API facade.
- `crates/gui-bridge` — Flutter Rust Bridge (FRB) FFI/WASM boundary (`mise run frb-gen`).
- `crates/sys-apps` — Embedded `/sys` assets crate (`build.rs` embeds `dist/**` into the client binary/WASM).
  - `crates/sys-apps/frontend/packages/sdk` — `@noosalt/sdk` (`api.vfs`, `api.http`, `api.shell`, `api.crdt`, `api.sys`).
  - `crates/sys-apps/frontend/apps/com.noosalt.*` — SolidJS + TypeScript system micro-frontends (`desktop`, `files`, `text-editor`, `members`, `app-store`, `terminal`, `agent`).
  - `crates/sys-apps/frontend/skills/` — Built-in client system skills embedded at `/sys/skills/`.
- `apps/gui` — Flutter Desktop/Mobile/Web Host shell, theme tokens (`--ns-*`), generic Host HTTP proxy (`com.noosalt.net@1:http`), standalone app container (`StandaloneAppSurface`), and trusted mount grant dialogs.

## 4. Creating or Packaging a Noosalt App

Each app directory contains:
- `manifest.json` (`schema_version: 1`, `id`, `name`, `version`, `entry`, `ui_kit`, `capabilities`, `requested_mounts`)
- `index.html` + compiled JS/CSS assets (`assets/main.js`, `assets/style.css`, `assets/icon.svg`)
- Consume Host design tokens via CSS variables (`--ns-surface`, `--ns-ink`, `--ns-primary`, `--ns-border`, `--ns-font-mono`) so Light/Dark themes stay synchronized automatically.
