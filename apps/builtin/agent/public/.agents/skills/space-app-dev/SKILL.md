---
name: space-app-dev
description: Build, validate, and package cross-platform Space Kernel apps from scratch inside Agent. Covers zero-build static ES module rules, strict package.json (spaceApp) manifest schema, three-plane capabilities, safe SVG icons, the full window.spacekernel runtime SDK, headless /srv services, and publishing to /apps/<app-id>. Use whenever creating, editing, or debugging a Space app.
---

# Developing Space Kernel Apps (Zero-Build Cross-Platform Guide)

Use this skill whenever building or modifying a user-authored Space Kernel app. Pair it with `/app/.agents/skills/space-app-ui/SKILL.md` for `--ui-*` tokens, `uiKit` classes, and responsive layout craft.

## 1. Execution Model & Cross-Platform Loading Iron Rules

Inside Agent's sandboxed `bash` shell, there is **no `node`, `pnpm`, `npm`, `tsc`, or Vite bundler**, and the Space Kernel installer copies static source trees without running a TypeScript/JSX compiler. Every Space app you author must be a **self-contained, zero-build static web package** (plain ES2022 JS modules, HTML, CSS, and static SVG/raster assets).

Follow these 5 non-negotiable rules so the app works identically on **Desktop, Mobile, and Web**:

1. **NEVER put inline `<script>...</script>` blocks in `index.html`**: Native hosts enforce `script-src 'self' 'wasm-unsafe-eval' blob:` (no `'unsafe-inline'`), so inline scripts are blocked on Desktop/Mobile.
2. **NEVER use classic `<script src="./...">` without `type="module"`**: Web host bundling only rewrites `<script type="module" src="...">`; classic external scripts fail to load inside opaque Web iframes.
3. **ALWAYS load JavaScript via `<script type="module" src="./assets/main.js"></script>`** (or `./main.js`), and link styles/images using relative paths (`./assets/style.css`, `./assets/icon.svg`). Relative ES module imports (`import { x } from "./state.js"`) work on both Web and Native.
4. **NEVER import `@spacekernel/sdk` or bare npm package names**: Static bundles do not resolve bare specifiers. Use the host-injected global **`const api = window.spacekernel;`** (or `globalThis.spacekernel` in headless `service`/`oneshot` workers), and always call **`await api.ready();`** in Surface units before reading `env()` / `mounts` / `launchTarget`.
5. **NEVER use browser storage or direct network APIs**: `localStorage`, `sessionStorage`, `IndexedDB`, `document.cookie`, raw `fetch()`, `WebSocket`, `history.pushState()`, and external CDNs are blocked or broken in `<iframe sandbox="allow-scripts">`. Use `api.vfs`, `api.http`, and `api.connect(...)` instead.

## 2. Package Directory Layout & Naming Constraints

```text
<app-id>/
├── package.json        # Single source of truth manifest (strictly validated)
├── index.html          # Surface entry (no inline <script>, uses type="module")
└── assets/
    ├── icon.svg        # Required non-empty static safe SVG/PNG/WebP/JPG/GIF
    ├── main.js         # Entry ES module calling window.spacekernel.ready()
    └── style.css       # App styles using --ui-* tokens & uiKit classes
```

- **Directory name == `package.json#name`**: The validator rejects any mismatch between the folder name and `name`.
- **Reverse-DNS `name` format**: Lowercase ASCII `[a-z0-9-]`, at least 2 dot-separated segments, first segment starts with `[a-z]`, no leading/trailing `-`, max 128 chars (e.g. `u.alice.kanban`, `org.team.expenses`). Never use `sys.*` for user-authored apps.
- **`version`**: Strict SemVer `MAJOR.MINOR.PATCH` without leading zeros (e.g. `"1.0.0"`).

## 3. Strict `package.json` (`spaceApp`) Schema

The kernel validates `package.json` with `deny_unknown_fields` on `spaceApp`, `units[]`, `capabilities[]`, and `triggers[]`. Unknown keys or wrong types immediately fail installation.

### Top-Level Fields
- `name`: Reverse-DNS package ID matching directory name.
- `version`: Strict SemVer `"MAJOR.MINOR.PATCH"`.
- `spaceApp`:
  - `schemaVersion`: **Must be integer `1`**.
  - `displayName`: **Required `LocalizedText` object** (NEVER a plain string!), e.g. `{ "en": "Kanban", "zh": "看板" }`.
  - `description`: Optional `LocalizedText` object.
  - `icon`: Required relative path inside the package, e.g. `"assets/icon.svg"`. Supported extensions: `.svg`, `.png`, `.webp`, `.jpg`, `.jpeg`, `.gif`.
  - `scope`: `"space"` (default — runs inside any collaborative or personal Space) or `"home"` (personal Home-scoped; can only be installed in the user's Personal Space). Use `"space"` unless building a personal cross-Space tool.
  - **Unit declaration (mutually exclusive — NEVER combine `units` with top-level single-unit fields)**:
    - **Recommended (`units` array)**: `units: [ { ... } ]` (non-empty).
    - **Single-surface shorthand**: Top-level `entry` (plus optional `uiKit`, `launchType`, `role`, `exported`, `provides`, `capabilities`, `triggers`), which expands into a single `surface` unit named `"main"`.

### `LocalizedText` Rules
Every `displayName`, `description`, and capability `reason` MUST be a non-empty object mapping valid BCP-47 locale tags (`en`, `zh`, `zh-CN`, `zh-Hans`, etc.) to non-empty trimmed strings (1–512 chars, no control chars except `\n`). Plain strings are **rejected**.

### `units[]` Fields
| Field | Values / Default | Notes |
| --- | --- | --- |
| `id` | `[a-z0-9_-]{1,64}` | Required, unique within package (e.g. `"main"`, `"worker"`). |
| `kind` | `"surface"` (default) \| `"service"` \| `"oneshot"` | Surfaces have HTML UI; `service`/`oneshot` run headless JS workers. |
| `entry` | Relative path | Required and must exist in package (`"index.html"` for surface, `"worker.js"` for service/oneshot). |
| `uiKit` | `boolean` (default `false`) | Set `true` on surfaces to receive Space Kernel `ui.css` tokens and `.ns-*` classes. |
| `launchType` | `"singleton"` (default) \| `"specified"` \| `"multiton"` | Use `"specified"` for file viewers/editors (one instance per opened target). |
| `role` | `"toplevel"` (default) \| `"layer"` \| `"embed"` | Normal windowed apps use `"toplevel"`. |
| `exported` | `boolean` | Defaults to `true` for first surface, `false` for other units. Set `true` on `service` units whose `provides` should be callable by other apps or Agent. |
| `activation` | `"manual"` \| `"on_demand"` | Surfaces default to `"manual"`; `service` units **must** use `"on_demand"` (default for service). |
| `idleTimeoutSecs` | `1..=300` (default `60`) | Optional, for `service` units. |
| `maxDurationSecs` | `1..=120` (default `120`) | Optional, for `oneshot` units. |
| `provides` | `string[]` | Exported userland `/srv` contracts in `<reverse-dns>@<major>` format (e.g. `"org.team.kanban@1"`). Never `kernel.*`. |
| `capabilities` | `CapabilityGrantSpec[]` | Adjacently tagged objects `{ "id", "arguments"?, "reason"? }`. |
| `triggers` | `UnitTrigger[]` | Optional activation/file-handler triggers (see below). |

### `triggers[]` Variants (`kind`-tagged)
- **File handler (on `surface`)**:
  ```json
  {
    "kind": "intent",
    "id": "open-csv",
    "targetKind": "file",
    "actions": ["view", "edit"],
    "mimeTypes": ["text/csv"],
    "extensions": [".csv"],
    "maxFiles": 1
  }
  ```
- **On-demand `/srv` activation (on `service`)**: `{ "kind": "service_connect", "contract": "org.team.kanban@1" }`
- **VFS watch**: `{ "kind": "vfs_change", "mount": "/space" }`
- **Timer**: `{ "kind": "timer", "intervalSecs": 300 }` (minimum `300`)
- **Topic**: `{ "kind": "topic", "topic": "kanban.*" }`

## 4. Three-Plane Capabilities & Security Redlines

Every capability entry in `capabilities[]` is `{ "id": "...", "arguments"?: { ... }, "reason"?: { "en": "...", "zh": "..." } }`.
**Rule**: Every **Tier-2** capability **MUST** include a localized `reason` object, or manifest validation fails.

| `id` | `arguments` | Mount / Effect | Tier & `reason` |
| --- | --- | --- | --- |
| `vfs:mount` | `{ "scope": "current_space", "node": "own_data", "mode": "ro" \| "rw" }` | Mounts app-private E2EE synced `/data` (required to use `/data`!). | Tier-0 (`reason` optional) |
| `vfs:mount` | `{ "scope": "current_space", "node": "files", "mode": "ro" \| "rw", "subpath"?: "/", "mountPoint"?: "/space" }` | Mounts Space `/files` at `/space` (or custom non-reserved `mountPoint`). | Tier-2 (**`reason` required**) |
| `vfs:mount` | `{ "scope": "current_space", "node": "members", "mode": "ro" \| "rw" }` | Mounts Space member profiles/avatars under `/etc/members`. | `ro`: Tier-1; `rw`: Tier-2 (`reason` required) |
| `vfs:mount` | `{ "scope": "current_space", "node": "apps" \| "root", "mode": "ro" \| "rw" }` | Mounts Space `/apps` or full 5-partition root. | Tier-2 (**`reason` required**) |
| `vfs:mount` | `{ "scope": "all_spaces", "node": "...", "mode": "ro" \| "rw" }` | `scope: "home"` packages ONLY. Mounts `/spaces/<hex>/...`. | Tier-2 (**`reason` required**) |
| `vfs:local` | *(FORBIDDEN — omit `arguments`)* | `scope: "home"` only; read-only `/local`. | Tier-2 (**`reason` required**) |
| `srv:connect` | `{ "contracts": [ ... ] }` (non-empty) | Connects to kernel services/portals or userland `/srv` contracts. | See contract tiers below |
| `io:http` | `{ "hosts": ["api.example.com", "*.example.org"] }` (or `["*"]` for public HTTPS) | Host-proxied `api.http`. No raw IPs, no `localhost`, no scheme/port/path. | Tier-2 (**`reason` required**) |
| `io:media` | `{ "scope": "microphone" }` (optional) | Microphone capture via `api.media`. | Tier-2 (**`reason` required**) |
| `io:shell` | *(FORBIDDEN — omit `arguments`)* | Sandboxed VFS shell (`api.shell`). | Tier-2 (**`reason` required**) |

### Common `srv:connect` Contracts
- **Tier-0 (`reason` optional)**: `"kernel.portal.open@1"`, `"kernel.portal.pick@1"`, `"kernel.portal.save_as@1"`, `"kernel.media@1"`
- **Tier-1 (`reason` optional)**: `"kernel.pubsub.watch@1"`, `"kernel.pubsub.ephemeral@1"`, `"kernel.domains.children.read@1"`, `"kernel.domains.children.manage@1"`, `"kernel.domains.read@1"`, `"kernel.pkg.read@1"`
- **Tier-2 (`reason` REQUIRED)**: `"kernel.spaces.read@1"`, `"kernel.domains.all.read@1"`, `"kernel.domains.governance@1"`, `"kernel.pkg.manage@1"`, `"kernel.host.prefs.read@1"`, `"kernel.host.prefs.write@1"`, `"kernel.host.assets.read@1"`, `"kernel.host.assets.write@1"`, `"kernel.wm@1"`, `"kernel.portal.security.space@1"`, `"kernel.portal.security.account@1"`, and **any userland contract** (`"org.team.svc@1"` or `"*"`).

### Hard Security Invariants (Validator Rejects Violations)
- **Air-Gap Redline**: NEVER combine `io:http` with `vfs:local`, `vfs:mount(node: "root")`, `vfs:mount(scope: "all_spaces")`, or `kernel.domains.all.read@1`.
- **No reserved custom `mountPoint`**: Custom `mountPoint` on `vfs:mount(current_space, files)` cannot start with `/sys`, `/local`, `/open`, `/app`, `/var`, `/dev`, `/data`, `/spaces`, `/domains`, `/ctx`, `/etc`, or `/home`.
- **Headless unit restriction**: `service` / `oneshot` units cannot request UI/control-plane capabilities (`kernel.portal.*`, `kernel.wm@1`, `kernel.host.*`, `kernel.spaces.read@1`, `io:media`).

## 5. Safe SVG Icon Rules

`assets/icon.svg` is parsed by a strict static SVG validator before installation:
- Must be valid UTF-8, non-empty, with root `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">...</svg>`.
- **Forbidden**: `<script>`, `<foreignObject>`, `<animate*>`, `<set>`, `<iframe>`, `<object>`, `<embed>`, any `on*` event attributes, numeric XML character entities (`&#...;`), `<![CDATA[...]]>`, CSS `@import` / backslash escapes, external URLs, or `data:image/svg` URLs.
- Stick to basic geometric primitives (`<rect>`, `<circle>`, `<path>`, `<line>`, `<polyline>`, `<polygon>`, `<g>`, `<defs>`, `<linearGradient>`).

## 6. `window.spacekernel` Runtime SDK Reference

### Lifecycle, Environment & Window Chrome
```js
const api = window.spacekernel;
const meta = await api.ready(); // { abiVersion, pid, appId, mounts, capabilities, launchTarget, env, tokens }
const env = api.env();          // { locale, isDark, pointer, spaceHex, spaceName, spaceRole, canWriteSpace, userHex }

const offEnv = api.onEnvChange((nextMeta) => { /* theme/locale/pointer/space updates */ });
const offSpace = api.onSpaceChange((_ev) => { /* reload Space data when VFS changes */ });
const offTarget = api.onOpenTarget((target) => { /* new file opened in specified/singleton app */ });

await api.window.setMeta({ title: "Board", subtitle: env.spaceName, dirty: false });
await api.nav.setCanGoBack(hasSubView);
const offBack = api.nav.onBack(() => { /* handle mobile/system back */ });
```

### Virtual Filesystem (`api.vfs`)
Remember: `/data/*` exists only if `vfs:mount(current_space, own_data)` is declared; `/space/*` exists only if `vfs:mount(current_space, files)` is declared; `/var/*` is always available for device-local scratch/cache (never synced); `/open/<handleId>` holds files/folders opened via `launchTarget` or `portal.pick`.

- `await api.vfs.stat(path)` -> `{ path, kind: "File"|"Directory"|"AppendLog", size, readonly, versionHex?, writePolicy? }`
- `await api.vfs.readdir(path)` -> `Array<{ name, kind, size, readonly, writePolicy? }>`
- `await api.vfs.readText(path)` / `await api.vfs.readBytes(path)` -> `string` / `Uint8Array`
- `await api.vfs.writeText(path, text)` / `await api.vfs.writeBytes(path, bytes)` -> `void`
- `await api.vfs.writeCas(path, content, expectedVersionHex)` -> `string | null` (optimistic CAS; `expectedVersionHex: null` requires creating a new file; throws `code === "Conflict"` on concurrent edit)
- `await api.vfs.mkdir(path)` / `await api.vfs.remove(path)` / `await api.vfs.rename(from, to)`
- `await api.vfs.mounts()` -> `Array<{ mountPoint, writable, source }>`
- `await api.vfs.history(path)` -> `Array<{ versionHex, authorUserHex, totalLength, parentCount }>`
- **Collaborative Append-Only Logs** (ideal for chat, comments, audit feeds, activity streams):
  - `await api.vfs.createLog(path)` (catch `err?.code === "AlreadyExists"`)
  - `await api.vfs.appendLog(path, content)` -> `VfsLogEvent`
  - `await api.vfs.readLog(path, { cursor?, limit?, direction?: "Forward" | "Backward" })` -> `{ events, nextCursor }` (each non-redacted event has `{ subkeyOwnerHex, subkeyNonceHex, authorUserHex, latestRecordHex, activeRecordHexes, body: Uint8Array }`)
  - `await api.vfs.mutateLog(path, ownerHex, nonceHex, parentRecordHexes, { kind: "Edit", body } | { kind: "Redact" })`

Always handle `err?.code === "NotFound"` on initial reads and create parent directories before writing nested files (`mkdir` ignoring `err?.code === "AlreadyExists"`).

### Outbound HTTP (`api.http`, requires `io:http`)
```js
const res = await api.http.fetch({
  url: "https://api.example.com/v1/items",
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ hello: "world" }),
});
if (!res.ok) throw new Error(`HTTP ${res.status}`);
// IMPORTANT: res.text() and res.json() are SYNCHRONOUS (NOT Promises!)
const data = res.json();
```
Streaming: `await api.http.stream(req, (chunkUint8Array) => { ... })` -> `{ status, contentType }`.

### File Portals & Permissions
- `api.sys.launchTarget()` -> `{ handleId, path, displayPath, name, mime, action, writable } | null`
- `await api.sys.open(path, { action?: "view" | "edit", forceChooser?: boolean })` (requires `kernel.portal.open@1`)
- `await api.sys.saveAs(suggestedName, textOrBytes)` -> `OpenTarget | null` (requires `kernel.portal.save_as@1`)
- `await api.portal.pick({ kind?: "file" | "directory", writable?: boolean, persistent?: boolean, multiple?: boolean, source?: "device" | "space" | "any" })` -> `PickedHandle[]` (each mounted at `handle.path`, requires `kernel.portal.pick@1`)
- `await api.permissions.query(target)` / `await api.permissions.request(target, { reason })`

### Real-Time Sync & Child Domains (`api.connect`)
- **PubSub (`kernel.pubsub.watch@1` / `kernel.pubsub.ephemeral@1`)**:
  ```js
  const ps = await api.connect("sys.pubsub@1");
  const off = ps.onEvent((ev) => {
    // ev.raw.kind: "recordAccepted" | "domainUpdated" | "domainsChanged" | "ephemeral" | "topic"
    if (ev.raw.kind === "recordAccepted") void reloadData();
  });
  await ps.call("watch", { includeParent: true });
  ```
- **Child Encrypted Domains (`kernel.domains.children.read@1` / `kernel.domains.children.manage@1`)**:
  ```js
  const dom = await api.connect("sys.domains@1");
  const { domains } = await dom.call("listChildren", {});
  // Methods: listChildren, createChild, mountChild, unmountChild, inviteMembers, removeMember, syncDomains
  ```

### Userland `/srv` Services (`api.srv`)
- **Provider (in `service` worker `worker.js` or exported `surface`)**:
  ```js
  const api = globalThis.spacekernel;
  await api.srv.serve("org.team.notes@1", {
    async onCall(req) {
      if (req.method === "meta.describe") {
        return {
          data: {
            contract: "org.team.notes@1",
            methods: [{ name: "summarize", params: { text: "string" } }],
          },
        };
      }
      if (req.method === "summarize") {
        return { data: { length: String(req.params.text || "").length } };
      }
      throw new Error(`Unknown method: ${req.method}`);
    },
  });
  ```
  Always implement `meta.describe` so Agent's `srv_describe` and other apps can inspect your service.
- **Caller (requires `srv:connect` for the contract or `"*"`)**:
  ```js
  const conn = await api.srv.connect({ kind: "contract", contract: "org.team.notes@1" });
  try {
    const reply = await conn.call("summarize", { text: "hello" });
    console.log(reply.data);
  } finally {
    await conn.close();
  }
  ```

### Error Codes (`err?.code`)
`"InvalidInput"`, `"NotFound"`, `"AlreadyExists"`, `"PermissionDenied"`, `"PermissionPromptRequired"`, `"Conflict"`, `"ReadOnly"`, `"NotADirectory"`, `"IsADirectory"`, `"NetworkError"`, `"Timeout"`, `"Cancelled"`, `"Unsupported"`.

## 7. Complete Minimal Working Template

### `u.example.tasks/package.json`
```json
{
  "name": "u.example.tasks",
  "version": "1.0.0",
  "spaceApp": {
    "schemaVersion": 1,
    "displayName": { "en": "Tasks", "zh": "任务看板" },
    "description": { "en": "Collaborative Space task tracker", "zh": "空间协作任务清单" },
    "icon": "assets/icon.svg",
    "scope": "space",
    "units": [
      {
        "id": "main",
        "kind": "surface",
        "entry": "index.html",
        "uiKit": true,
        "launchType": "singleton",
        "capabilities": [
          {
            "id": "vfs:mount",
            "arguments": { "scope": "current_space", "node": "own_data", "mode": "rw" }
          },
          {
            "id": "srv:connect",
            "arguments": { "contracts": ["kernel.pubsub.watch@1"] }
          }
        ]
      }
    ]
  }
}
```

### `u.example.tasks/assets/icon.svg`
```xml
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <rect width="32" height="32" rx="8" fill="#2563eb"/>
  <path d="M9 16.5l4.5 4.5L23 11.5" fill="none" stroke="#ffffff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
```

### `u.example.tasks/index.html`
```html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Tasks</title>
  <link rel="stylesheet" href="./assets/style.css" />
</head>
<body>
  <div id="app" class="app-shell"></div>
  <script type="module" src="./assets/main.js"></script>
</body>
</html>
```

### `u.example.tasks/assets/main.js`
```js
const DATA_PATH = "/data/tasks.json";
const api = window.spacekernel;

let state = { items: [] };
let lastVersionHex = null;

async function loadState() {
  try {
    const st = await api.vfs.stat(DATA_PATH);
    lastVersionHex = st.versionHex ?? null;
    const raw = await api.vfs.readText(DATA_PATH);
    const parsed = JSON.parse(raw);
    state = Array.isArray(parsed?.items) ? parsed : { items: [] };
  } catch (err) {
    if (err?.code === "NotFound") {
      state = { items: [] };
      lastVersionHex = null;
    } else {
      throw err;
    }
  }
}

async function saveState() {
  const payload = JSON.stringify({ version: 1, ...state }, null, 2);
  try {
    lastVersionHex = await api.vfs.writeCas(DATA_PATH, payload, lastVersionHex);
  } catch (err) {
    if (err?.code === "Conflict") {
      await api.vfs.writeText(DATA_PATH, payload);
      const st = await api.vfs.stat(DATA_PATH);
      lastVersionHex = st.versionHex ?? null;
    } else {
      throw err;
    }
  }
}

function render() {
  const root = document.getElementById("app");
  if (!root) return;
  root.innerHTML = "";
  const header = document.createElement("header");
  header.className = "ns-bar";
  const title = document.createElement("strong");
  title.textContent = api.env().spaceName || "Tasks";
  header.appendChild(title);
  root.appendChild(header);

  const list = document.createElement("main");
  list.className = "task-list";
  for (const item of state.items) {
    const row = document.createElement("div");
    row.className = "ns-list-item";
    row.textContent = item.title;
    list.appendChild(row);
  }
  root.appendChild(list);
}

async function boot() {
  await api.ready();
  await loadState();
  render();

  api.onEnvChange(() => render());
  api.onSpaceChange(async () => {
    await loadState();
    render();
  });

  try {
    const ps = await api.connect("sys.pubsub@1");
    ps.onEvent((ev) => {
      if (ev.raw?.kind === "recordAccepted") {
        void loadState().then(render);
      }
    });
    await ps.call("watch", { includeParent: true });
  } catch {
    // Graceful fallback if watch permission was not granted
  }
}

void boot();
```

## 8. Mandatory Self-Check & Publishing Handoff

Before finishing, run a static validation pass in `bash` against the generated package folder `<pkgDir>` (replace `<pkgDir>` with your actual folder path):

```bash
PKG="<pkgDir>"
DIR_NAME="$(basename "$PKG")"
jq -e --arg id "$DIR_NAME" '
  .name == $id and
  (.name | test("^[a-z][a-z0-9-]*(\\.[a-z0-9][a-z0-9-]*)+$")) and
  (.version | test("^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$")) and
  .spaceApp.schemaVersion == 1 and
  (.spaceApp.displayName | type == "object" and length > 0) and
  (.spaceApp.icon | type == "string" and length > 0)
' "$PKG/package.json"
```

Also verify:
1. Every `entry` file and `spaceApp.icon` file exists and is non-empty inside `<pkgDir>`.
2. Zero inline `<script>...</script>` blocks in HTML, zero non-module `<script src=...>`, zero `import ... from "@spacekernel/sdk"`, zero `localStorage` or raw `fetch()`, and zero `on*=` inline handlers.
3. Every Tier-2 capability (`vfs:mount` on `files`/`apps`/`root`/`all_spaces`, `io:http`, `io:media`, `io:shell`, `vfs:local`, userland `srv:connect`) has a localized `reason` object, and `io:http` is never combined with ambient bulk data capabilities.

### Handing Off to the User for Installation
Agent's workspace (`/open/*` or `/(data|var)/scratch/*`) is isolated from the Space's `/apps` partition, which requires `ManagersOnly` write policy for App Store discovery. After creating `<app-id>/` in the workspace, tell the user:
1. Ensure they are a Space **Owner** or **Manager**.
2. Publish the folder into the Space's `/apps/<app-id>` partition:
   - Via **Terminal**: run `app-copy /space/<relative-path>/<app-id> /space/apps/<app-id>` (automatically stamps `ManagersOnly` policy and verifies `schemaVersion: 1`), **or**
   - Via **Files**: switch to the Space's physical root `/apps` directory and copy `<app-id>/` into it.
3. Open **App Store**, refresh, review the requested permissions, and click **Install**.
