/**
 * Authoritative HTTP Content-Security-Policy header enforced on Native loopback
 * Worker scripts (`/_spacekernel/worker-entry/<secret>` and imported ES modules).
 *
 * Blocks nested Worker spawning (`worker-src 'none'; child-src 'none'`) and all
 * direct network egress (`connect-src 'none'`), forcing all I/O through the
 * transferred `MessagePort` to the zero-app-code bootstrap document.
 */
export const NATIVE_WORKER_SCRIPT_CSP =
  "default-src 'none'; " +
  "script-src 'self' 'wasm-unsafe-eval'; " +
  "worker-src 'none'; " +
  "child-src 'none'; " +
  "connect-src 'none';";

function escapeInlineScript(js: string): string {
  return js.replace(/<\/(script)/gi, "<\\/$1");
}

/**
 * Builds the zero-static-import prelude executed as the entry script of every
 * isolated headless `DedicatedWorker` (both Web opaque `srcdoc` and Native
 * loopback bootstrap).
 *
 * Wires the worker `globalThis.spacekernel` runtime directly to the compiled
 * `@spacekernel/sdk` runtime-core bundle (`sdkRuntimeJs`) instead of duplicating
 * the RPC/service-bus/FS client in the prelude.
 *
 * Security invariants:
 * 1. Captures `URL.revokeObjectURL` / `URL.createObjectURL` / `Blob` BEFORE
 *    freezing globals so userland code cannot retain or forge blob URLs.
 * 2. Walks `globalThis` and its prototype chain (plus `navigator` prototypes)
 *    to non-configurably disable nested Worker constructors, classic
 *    `importScripts`, direct network APIs, and ambient browser storage APIs.
 * 3. Evaluates `sdkRuntimeJs` strictly inside a private closure so no loader
 *    binding leaks onto `globalThis`, binds a one-shot `self.onmessage`
 *    handshake for `spacekernel:worker-init`, installs frozen
 *    `globalThis.spacekernel`, and dynamically `import()`s the app entrypoint
 *    inside a `try / finally` revocation barrier.
 */
export function buildIsolatedWorkerPreludeJs(sdkRuntimeJs: string): string {
  if (typeof sdkRuntimeJs !== "string" || sdkRuntimeJs.trim().length === 0) {
    throw new Error("buildIsolatedWorkerPreludeJs requires non-empty @spacekernel/sdk runtime bundle");
  }

  return (
    `(function() {\n` +
    `  'use strict';\n` +
    `  const savedBlob = typeof Blob === 'function' ? Blob : null;\n` +
    `  const savedCreateObjectURL =\n` +
    `    typeof URL === 'function' && typeof URL.createObjectURL === 'function'\n` +
    `      ? URL.createObjectURL.bind(URL)\n` +
    `      : null;\n` +
    `  const savedRevokeObjectURL =\n` +
    `    typeof URL === 'function' && typeof URL.revokeObjectURL === 'function'\n` +
    `      ? URL.revokeObjectURL.bind(URL)\n` +
    `      : null;\n` +
    `\n` +
    `  try { self.postMessage({ type: 'spacekernel:prelude-loaded' }); } catch (_) {}\n` +
    `\n` +
    `  const blockedGlobals = [\n` +
    `    'Blob',\n` +
    `    'Worker',\n` +
    `    'SharedWorker',\n` +
    `    'importScripts',\n` +
    `    'fetch',\n` +
    `    'XMLHttpRequest',\n` +
    `    'WebSocket',\n` +
    `    'EventSource',\n` +
    `    'WebTransport',\n` +
    `    'BroadcastChannel',\n` +
    `    'caches',\n` +
    `    'indexedDB',\n` +
    `    'FileSystemSyncAccessHandle',\n` +
    `    'webkitRequestFileSystem',\n` +
    `    'webkitRequestFileSystemSync',\n` +
    `  ];\n` +
    `\n` +
    `  const targets = [];\n` +
    `  let cur = globalThis;\n` +
    `  while (cur && cur !== Object.prototype) {\n` +
    `    targets.push(cur);\n` +
    `    cur = Object.getPrototypeOf(cur);\n` +
    `  }\n` +
    `  for (const target of targets) {\n` +
    `    for (const name of blockedGlobals) {\n` +
    `      try {\n` +
    `        Object.defineProperty(target, name, {\n` +
    `          value: undefined,\n` +
    `          writable: false,\n` +
    `          configurable: false,\n` +
    `          enumerable: false,\n` +
    `        });\n` +
    `      } catch (_) {\n` +
    `        try {\n` +
    `          target[name] = undefined;\n` +
    `        } catch (_) {}\n` +
    `      }\n` +
    `    }\n` +
    `  }\n` +
    `\n` +
    `  if (typeof URL === 'function') {\n` +
    `    for (const urlMethod of ['createObjectURL', 'revokeObjectURL']) {\n` +
    `      try {\n` +
    `        Object.defineProperty(URL, urlMethod, {\n` +
    `          value: undefined,\n` +
    `          writable: false,\n` +
    `          configurable: false,\n` +
    `          enumerable: false,\n` +
    `        });\n` +
    `      } catch (_) {\n` +
    `        try {\n` +
    `          URL[urlMethod] = undefined;\n` +
    `        } catch (_) {}\n` +
    `      }\n` +
    `    }\n` +
    `  }\n` +
    `\n` +
    `  if (typeof navigator === 'object' && navigator !== null) {\n` +
    `    const navBlocked = ['sendBeacon', 'storage', 'locks', 'serviceWorker'];\n` +
    `    const navTargets = [navigator, Object.getPrototypeOf(navigator)];\n` +
    `    for (const nt of navTargets) {\n` +
    `      if (!nt || nt === Object.prototype) continue;\n` +
    `      for (const name of navBlocked) {\n` +
    `        try {\n` +
    `          Object.defineProperty(nt, name, {\n` +
    `            value: undefined,\n` +
    `            writable: false,\n` +
    `            configurable: false,\n` +
    `            enumerable: false,\n` +
    `          });\n` +
    `        } catch (_) {}\n` +
    `      }\n` +
    `    }\n` +
    `  }\n` +
    `\n` +
    `  function loadSdkRuntimeCore() {\n` +
    sdkRuntimeJs +
    `\n` +
    `    return typeof SpaceKernelSdk !== 'undefined' ? SpaceKernelSdk : null;\n` +
    `  }\n` +
    `\n` +
    `  function deepFreezeApi(root) {\n` +
    `    const seen = new Set();\n` +
    `    function visit(val) {\n` +
    `      if (!val || typeof val !== 'object' || seen.has(val)) return;\n` +
    `      seen.add(val);\n` +
    `      for (const key of Object.keys(val)) {\n` +
    `        visit(val[key]);\n` +
    `      }\n` +
    `      Object.freeze(val);\n` +
    `    }\n` +
    `    visit(root);\n` +
    `    return root;\n` +
    `  }\n` +
    `\n` +
    `  function installWorkerSdk(port, meta) {\n` +
    `    const sdkMod = loadSdkRuntimeCore();\n` +
    `    if (!sdkMod || typeof sdkMod.createRuntimeCore !== 'function') {\n` +
    `      throw new Error('spacekernel runtime-core unavailable in worker prelude');\n` +
    `    }\n` +
    `    const core = sdkMod.createRuntimeCore();\n` +
    `    core.attachPort(port, meta || {});\n` +
    `    const frozenMeta = Object.freeze(Object.assign({}, meta || {}));\n` +
    `    const sdk = deepFreezeApi(\n` +
    `      Object.assign({}, core.api, {\n` +
    `        meta: frozenMeta,\n` +
    `        on: core.onRawEvent,\n` +
    `      }),\n` +
    `    );\n` +
    `    Object.defineProperty(globalThis, 'spacekernel', {\n` +
    `      value: sdk,\n` +
    `      writable: false,\n` +
    `      configurable: false,\n` +
    `      enumerable: true,\n` +
    `    });\n` +
    `  }\n` +
    `\n` +
    `  function decodeBase64Bytes(b64) {\n` +
    `    const bin = atob(b64);\n` +
    `    const out = new Uint8Array(bin.length);\n` +
    `    for (let i = 0; i < bin.length; i++) {\n` +
    `      out[i] = bin.charCodeAt(i);\n` +
    `    }\n` +
    `    return out;\n` +
    `  }\n` +
    `\n` +
    `  let initialized = false;\n` +
    `  self.onmessage = async function(ev) {\n` +
    `    if (initialized) return;\n` +
    `    const msg = ev && ev.data;\n` +
    `    if (!msg || msg.type !== 'spacekernel:worker-init') return;\n` +
    `    const port = msg.port;\n` +
    `    if (!port || typeof port.postMessage !== 'function') return;\n` +
    `    initialized = true;\n` +
    `    self.onmessage = null;\n` +
    `\n` +
    `    const createdUrls = [];\n` +
    `    try {\n` +
    `      installWorkerSdk(port, msg.meta || {});\n` +
    `      if (typeof msg.entryUrl === 'string' && msg.entryUrl.length > 0) {\n` +
    `        port.postMessage({ type: 'spacekernel:worker-prelude-ready' });\n` +
    `        await import(msg.entryUrl);\n` +
    `        return;\n` +
    `      }\n` +
    `      if (!savedBlob || !savedCreateObjectURL || !savedRevokeObjectURL) {\n` +
    `        throw new Error('worker blob loader unavailable');\n` +
    `      }\n` +
    `      const files = Array.isArray(msg.files) ? msg.files : [];\n` +
    `      const fileMap = new Map();\n` +
    `      for (const f of files) {\n` +
    `        if (f && typeof f.path === 'string' && typeof f.base64 === 'string') {\n` +
    `          fileMap.set(f.path.replace(/^\\/+/, ''), {\n` +
    `            mime: typeof f.mime === 'string' && f.mime ? f.mime : 'text/javascript',\n` +
    `            bytes: decodeBase64Bytes(f.base64),\n` +
    `          });\n` +
    `        }\n` +
    `      }\n` +
    `\n` +
    `      const urlCache = new Map();\n` +
    `      const visiting = new Set();\n` +
    `      const decoder = new TextDecoder();\n` +
    `      function normalizeRel(baseDir, rawSpec) {\n` +
    `        const clean = rawSpec.split('#')[0].split('?')[0].trim();\n` +
    `        if (!clean || /^(?:data:|blob:|https?:|node:)/i.test(clean)) return null;\n` +
    `        const combined = clean.startsWith('/')\n` +
    `          ? clean.slice(1)\n` +
    `          : (baseDir ? baseDir + '/' + clean : clean);\n` +
    `        const parts = [];\n` +
    `        for (const seg of combined.split('/')) {\n` +
    `          if (!seg || seg === '.') continue;\n` +
    `          if (seg === '..') {\n` +
    `            if (parts.length === 0) return null;\n` +
    `            parts.pop();\n` +
    `          } else {\n` +
    `            parts.push(seg);\n` +
    `          }\n` +
    `        }\n` +
    `        const joined = parts.join('/');\n` +
    `        return fileMap.has(joined) ? joined : null;\n` +
    `      }\n` +
    `\n` +
    `      function buildModuleBlobUrl(path) {\n` +
    `        if (urlCache.has(path)) return urlCache.get(path);\n` +
    `        if (visiting.has(path)) {\n` +
    `          throw new Error('circular ES module import detected: ' + path);\n` +
    `        }\n` +
    `        const entry = fileMap.get(path);\n` +
    `        if (!entry) return null;\n` +
    `        visiting.add(path);\n` +
    `        try {\n` +
    `          const slashIdx = path.lastIndexOf('/');\n` +
    `          const baseDir = slashIdx === -1 ? '' : path.slice(0, slashIdx);\n` +
    `          let source = decoder.decode(entry.bytes);\n` +
    `          source = source.replace(\n` +
    `            /(\\b(?:import|export)\\s*(?:[^'"\`;]*?\\bfrom\\s*)?|\\bimport\\s*\\(\\s*)(['"])([^'"]+)\\2/g,\n` +
    `            function(full, prefix, quote, spec) {\n` +
    `              const resolved = normalizeRel(baseDir, spec);\n` +
    `              if (!resolved) return full;\n` +
    `              const childUrl = buildModuleBlobUrl(resolved);\n` +
    `              return childUrl ? prefix + quote + childUrl + quote : full;\n` +
    `            },\n` +
    `          );\n` +
    `          const blobUrl = savedCreateObjectURL(\n` +
    `            new savedBlob([source], { type: 'text/javascript' }),\n` +
    `          );\n` +
    `          urlCache.set(path, blobUrl);\n` +
    `          createdUrls.push(blobUrl);\n` +
    `          return blobUrl;\n` +
    `        } finally {\n` +
    `          visiting.delete(path);\n` +
    `        }\n` +
    `      }\n` +
    `\n` +
    `      let appBlobUrl = null;\n` +
    `      if (typeof msg.entryPath === 'string' && fileMap.has(msg.entryPath.replace(/^\\/+/, ''))) {\n` +
    `        appBlobUrl = buildModuleBlobUrl(msg.entryPath.replace(/^\\/+/, ''));\n` +
    `      } else if (typeof msg.entryCode === 'string' && msg.entryCode.length > 0) {\n` +
    `        appBlobUrl = savedCreateObjectURL(\n` +
    `          new savedBlob([msg.entryCode], { type: 'text/javascript' }),\n` +
    `        );\n` +
    `        createdUrls.push(appBlobUrl);\n` +
    `      } else {\n` +
    `        throw new Error('missing worker entry module');\n` +
    `      }\n` +
    `\n` +
    `      port.postMessage({ type: 'spacekernel:worker-prelude-ready' });\n` +
    `      try {\n` +
    `        await import(appBlobUrl);\n` +
    `      } finally {\n` +
    `        for (const u of createdUrls) {\n` +
    `          try { savedRevokeObjectURL(u); } catch (_) {}\n` +
    `        }\n` +
    `      }\n` +
    `    } catch (err) {\n` +
    `      for (const u of createdUrls) {\n` +
    `        try { savedRevokeObjectURL(u); } catch (_) {}\n` +
    `      }\n` +
    `      try {\n` +
    `        port.postMessage({\n` +
    `          type: 'spacekernel:worker-init-error',\n` +
    `          message: err && err.message ? String(err.message) : String(err),\n` +
    `        });\n` +
    `      } catch (_) {}\n` +
    `    }\n` +
    `  };\n` +
    `})();\n`
  );
}

export function buildWebWorkerBootstrapHtml(args: {
  bootNonce: string;
  attachNonce: string;
  workerId: string;
  sdkJs: string;
}): string {
  const csp =
    "default-src 'none'; " +
    "base-uri 'none'; " +
    "form-action 'none'; " +
    `script-src 'nonce-${args.bootNonce}' blob: 'wasm-unsafe-eval'; ` +
    "worker-src blob:; " +
    "child-src blob:; " +
    "connect-src 'none'; " +
    "frame-src 'none'; " +
    "object-src 'none';";

  const preludeJson = JSON.stringify(buildIsolatedWorkerPreludeJs(args.sdkJs));
  const cfgJson = JSON.stringify({
    attachNonce: args.attachNonce,
    workerId: args.workerId,
  });

  const js = `(function(cfg, preludeSource) {
  'use strict';
  try { if (document.currentScript) document.currentScript.remove(); } catch (_) {}
  const ctrlCh = new MessageChannel();
  const ctrlPort = ctrlCh.port1;
  let worker = null;
  let preludeUrl = null;
  let terminated = false;

  function revokePreludeUrl() {
    if (!preludeUrl) return;
    const u = preludeUrl;
    preludeUrl = null;
    try { URL.revokeObjectURL(u); } catch (_) {}
  }

  function killWorker() {
    if (terminated) return;
    terminated = true;
    revokePreludeUrl();
    const w = worker;
    worker = null;
    if (w) {
      try { w.terminate(); } catch (_) {}
    }
    try {
      ctrlPort.postMessage({
        type: 'spacekernel:worker-terminated',
        workerId: cfg.workerId,
      });
    } catch (_) {}
    try { ctrlPort.close(); } catch (_) {}
  }

  ctrlPort.onmessage = function(ev) {
    const msg = ev && ev.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'spacekernel:worker-terminate') {
      killWorker();
      return;
    }
    if (msg.type === 'spacekernel:worker-start') {
      if (terminated || worker) return;
      const rpcPort = msg.rpcPort;
      if (!rpcPort || typeof rpcPort.postMessage !== 'function') return;
      try {
        const blob = new Blob([preludeSource], { type: 'text/javascript' });
        preludeUrl = URL.createObjectURL(blob);
        worker = new Worker(preludeUrl, { name: cfg.workerId });
      } catch (err) {
        revokePreludeUrl();
        try {
          ctrlPort.postMessage({
            type: 'spacekernel:worker-error',
            workerId: cfg.workerId,
            message: err && err.message ? String(err.message) : String(err),
          });
        } catch (_) {}
        killWorker();
        return;
      }

      worker.onmessage = function(wev) {
        if (wev && wev.data && wev.data.type === 'spacekernel:prelude-loaded') {
          revokePreludeUrl();
          if (worker) worker.onmessage = null;
        }
      };
      worker.onerror = function(errEv) {
        revokePreludeUrl();
        try {
          ctrlPort.postMessage({
            type: 'spacekernel:worker-error',
            workerId: cfg.workerId,
            message: errEv && errEv.message ? String(errEv.message) : 'worker error',
          });
        } catch (_) {}
      };
      worker.onmessageerror = function() {
        try {
          ctrlPort.postMessage({
            type: 'spacekernel:worker-error',
            workerId: cfg.workerId,
            message: 'worker message deserialization error',
          });
        } catch (_) {}
      };

      worker.postMessage(
        {
          type: 'spacekernel:worker-init',
          port: rpcPort,
          meta: msg.meta || {},
          entryPath: msg.entryPath || '',
          entryCode: msg.entryCode || '',
          files: Array.isArray(msg.files) ? msg.files : [],
        },
        [rpcPort],
      );
      ctrlPort.postMessage({
        type: 'spacekernel:worker-spawned',
        workerId: cfg.workerId,
      });
    }
  };
  ctrlPort.start();
  window.parent.postMessage(
    {
      type: 'spacekernel:worker-attach',
      attachNonce: cfg.attachNonce,
      workerId: cfg.workerId,
    },
    '*',
    [ctrlCh.port2],
  );
})(${cfgJson}, ${preludeJson});`;

  return (
    "<!doctype html><html><head>" +
    '<meta charset="utf-8" />' +
    `<meta http-equiv="Content-Security-Policy" content="${csp}" />` +
    `<script nonce="${args.bootNonce}">\n${escapeInlineScript(js)}\n</script>` +
    "</head><body></body></html>"
  );
}
