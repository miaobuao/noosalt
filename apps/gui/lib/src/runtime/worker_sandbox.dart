import 'dart:convert';

/// Authoritative HTTP Content-Security-Policy header enforced on Native loopback
/// Worker scripts (`/_spacekernel/worker-entry/<secret>` and imported ES modules).
///
/// Blocks nested Worker spawning (`worker-src 'none'; child-src 'none'`) and all
/// direct network egress (`connect-src 'none'`), forcing all I/O through the
/// transferred `MessagePort` to the zero-app-code bootstrap document.
const String kNativeWorkerScriptCsp =
    "default-src 'none'; "
    "script-src 'self' 'wasm-unsafe-eval'; "
    "worker-src 'none'; "
    "child-src 'none'; "
    "connect-src 'none';";

String _escapeInlineScript(String js) => js.replaceAllMapped(
  RegExp(r'</(script)', caseSensitive: false),
  (m) => '<\\/${m.group(1)!}',
);

/// Builds the zero-static-import module prelude executed as the entry script of
/// every isolated headless `DedicatedWorker` (both Web opaque `srcdoc` and Native
/// loopback bootstrap).
///
/// Security invariants:
/// 1. Captures `URL.revokeObjectURL` / `URL.createObjectURL` / `Blob` BEFORE
///    freezing globals so userland code cannot retain or forge blob URLs.
/// 2. Walks `globalThis`, `DedicatedWorkerGlobalScope.prototype`, and
///    `WorkerGlobalScope.prototype` (plus `navigator` prototypes) to permanently
///    disable nested Worker constructors, classic `importScripts`, direct network
///    APIs, and ambient browser storage APIs.
/// 3. Binds a one-shot `self.onmessage` handshake that accepts a single
///    `spacekernel:worker-init` message carrying the host `MessagePort`,
///    immediately clears `self.onmessage`, installs `globalThis.spacekernel`
///    backed by that port, and dynamically `import()`s the app entrypoint inside
///    a `try { ... } finally { savedRevokeObjectURL(...) }` barrier.
String buildIsolatedWorkerPreludeJs() {
  return r'''
(function() {
  'use strict';
  const savedBlob = typeof Blob === 'function' ? Blob : null;
  const savedCreateObjectURL =
    typeof URL === 'function' && typeof URL.createObjectURL === 'function'
      ? URL.createObjectURL.bind(URL)
      : null;
  const savedRevokeObjectURL =
    typeof URL === 'function' && typeof URL.revokeObjectURL === 'function'
      ? URL.revokeObjectURL.bind(URL)
      : null;

  // Signal to bootstrap iframe that this module script has finished loading so
  // the bootstrap can safely revoke the prelude Blob URL without racing fetch.
  try { self.postMessage({ type: 'spacekernel:prelude-loaded' }); } catch (_) {}

  const blockedGlobals = [
    'Worker',
    'SharedWorker',
    'importScripts',
    'fetch',
    'XMLHttpRequest',
    'WebSocket',
    'EventSource',
    'WebTransport',
    'BroadcastChannel',
    'caches',
    'indexedDB',
    'FileSystemSyncAccessHandle',
    'webkitRequestFileSystem',
    'webkitRequestFileSystemSync',
  ];

  const targets = [];
  let cur = globalThis;
  while (cur && cur !== Object.prototype) {
    targets.push(cur);
    cur = Object.getPrototypeOf(cur);
  }
  for (const target of targets) {
    for (const name of blockedGlobals) {
      try {
        Object.defineProperty(target, name, {
          value: undefined,
          writable: false,
          configurable: false,
          enumerable: false,
        });
      } catch (_) {
        try {
          target[name] = undefined;
        } catch (_) {}
      }
    }
  }

  if (typeof navigator === 'object' && navigator !== null) {
    const navBlocked = ['sendBeacon', 'storage', 'locks', 'serviceWorker'];
    const navTargets = [navigator, Object.getPrototypeOf(navigator)];
    for (const nt of navTargets) {
      if (!nt || nt === Object.prototype) continue;
      for (const name of navBlocked) {
        try {
          Object.defineProperty(nt, name, {
            value: undefined,
            writable: false,
            configurable: false,
            enumerable: false,
          });
        } catch (_) {}
      }
    }
  }

  function installWorkerSdk(port, meta) {
    let nextId = 1;
    const pending = new Map();
    const listeners = new Map();

    function collectTransferables(value, out) {
      if (!value || typeof value !== 'object') return;
      if (value instanceof ArrayBuffer) {
        if (!out.includes(value)) out.push(value);
        return;
      }
      if (ArrayBuffer.isView(value)) {
        const buf = value.buffer;
        if (
          buf instanceof ArrayBuffer &&
          value.byteOffset === 0 &&
          value.byteLength === buf.byteLength &&
          !out.includes(buf)
        ) {
          out.push(buf);
        }
        return;
      }
      if (Array.isArray(value)) {
        for (const item of value) collectTransferables(item, out);
        return;
      }
      for (const key of Object.keys(value)) {
        collectTransferables(value[key], out);
      }
    }

    port.onmessage = function(ev) {
      const msg = ev && ev.data;
      if (!msg || typeof msg !== 'object') return;
      if (msg.event && typeof msg.event === 'string') {
        const set = listeners.get(msg.event);
        if (set) {
          for (const fn of Array.from(set)) {
            try { fn(msg.payload); } catch (_) {}
          }
        }
        return;
      }
      if (msg.id !== undefined && pending.has(msg.id)) {
        const entry = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else {
          const err = new Error(
            msg.errorMessage || msg.error || 'worker host rpc failed',
          );
          if (msg.errorCode) err.code = String(msg.errorCode);
          entry.reject(err);
        }
      }
    };
    if (typeof port.start === 'function') {
      port.start();
    }

    function call(method, params, options) {
      const id = nextId++;
      const cleanParams =
        params && typeof params === 'object' ? Object.assign({}, params) : {};
      delete cleanParams.signal;
      const msg = {
        id: id,
        method: String(method || ''),
        params: cleanParams,
      };
      if (options && typeof options.connectionId === 'string') {
        msg.connectionId = options.connectionId;
      }
      const transfers = [];
      collectTransferables(cleanParams, transfers);
      return new Promise(function(resolve, reject) {
        const sig = options && options.signal;
        if (sig && sig.aborted) {
          const err = new Error('operation aborted');
          err.code = 'Cancelled';
          reject(err);
          return;
        }
        let onAbort = null;
        const cleanup = function() {
          if (sig && onAbort) {
            try { sig.removeEventListener('abort', onAbort); } catch (_) {}
          }
        };
        pending.set(id, {
          resolve: function(val) { cleanup(); resolve(val); },
          reject: function(err) { cleanup(); reject(err); },
        });
        if (sig && typeof sig.addEventListener === 'function') {
          onAbort = function() {
            if (!pending.has(id)) return;
            pending.delete(id);
            const err = new Error('operation aborted');
            err.code = 'Cancelled';
            reject(err);
          };
          sig.addEventListener('abort', onAbort, { once: true });
        }
        try {
          port.postMessage(msg, transfers);
        } catch (err) {
          pending.delete(id);
          cleanup();
          reject(err);
        }
      });
    }

    function on(eventName, handler) {
      if (typeof handler !== 'function') return function() {};
      const key = String(eventName || '');
      let set = listeners.get(key);
      if (!set) {
        set = new Set();
        listeners.set(key, set);
      }
      set.add(handler);
      return function() {
        set.delete(handler);
      };
    }

    const sdk = Object.freeze({
      meta: Object.freeze(Object.assign({}, meta || {})),
      call: call,
      on: on,
      vfs: Object.freeze({
        stat: (path) => call('vfs.stat', { path }),
        readdir: (path) => call('vfs.readdir', { path }),
        read: (path) => call('vfs.read', { path, encoding: 'utf8' }),
        readBytes: (path) => call('vfs.read', { path, encoding: 'bytes' }),
        write: (path, data) => call('vfs.write', { path, data }),
        remove: (path) => call('vfs.remove', { path }),
        mkdir: (path) => call('vfs.mkdir', { path }),
      }),
      permissions: Object.freeze({
        query: (target) => call('permissions.query', { target }),
        request: (target) => call('permissions.request', { target }),
        revoke: (target) => call('permissions.revoke', { target }),
      }),
    });

    Object.defineProperty(globalThis, 'spacekernel', {
      value: sdk,
      writable: false,
      configurable: false,
      enumerable: true,
    });
  }

  function decodeBase64Bytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  let initialized = false;
  self.onmessage = async function(ev) {
    if (initialized) return;
    const msg = ev && ev.data;
    if (!msg || msg.type !== 'spacekernel:worker-init') return;
    const port = msg.port;
    if (!port || typeof port.postMessage !== 'function') return;
    initialized = true;
    self.onmessage = null;

    installWorkerSdk(port, msg.meta || {});
    const createdUrls = [];
    try {
      if (typeof msg.entryUrl === 'string' && msg.entryUrl.length > 0) {
        port.postMessage({ type: 'spacekernel:worker-prelude-ready' });
        await import(msg.entryUrl);
        return;
      }
      if (!savedBlob || !savedCreateObjectURL || !savedRevokeObjectURL) {
        throw new Error('worker blob loader unavailable');
      }
      const files = Array.isArray(msg.files) ? msg.files : [];
      const fileMap = new Map();
      for (const f of files) {
        if (f && typeof f.path === 'string' && typeof f.base64 === 'string') {
          fileMap.set(f.path.replace(/^\/+/, ''), {
            mime: typeof f.mime === 'string' && f.mime ? f.mime : 'text/javascript',
            bytes: decodeBase64Bytes(f.base64),
          });
        }
      }

      const urlCache = new Map();
      const decoder = new TextDecoder();
      function normalizeRel(baseDir, rawSpec) {
        const clean = rawSpec.split('#')[0].split('?')[0].trim();
        if (!clean || /^(?:data:|blob:|https?:|node:)/i.test(clean)) return null;
        const combined = clean.startsWith('/')
          ? clean.slice(1)
          : (baseDir ? baseDir + '/' + clean : clean);
        const parts = [];
        for (const seg of combined.split('/')) {
          if (!seg || seg === '.') continue;
          if (seg === '..') {
            if (parts.length === 0) return null;
            parts.pop();
          } else {
            parts.push(seg);
          }
        }
        const joined = parts.join('/');
        return fileMap.has(joined) ? joined : null;
      }

      function buildModuleBlobUrl(path) {
        if (urlCache.has(path)) return urlCache.get(path);
        const entry = fileMap.get(path);
        if (!entry) return null;
        const slashIdx = path.lastIndexOf('/');
        const baseDir = slashIdx === -1 ? '' : path.slice(0, slashIdx);
        let source = decoder.decode(entry.bytes);
        source = source.replace(
          /(\b(?:import|export)\s+(?:[^'"]*?\s+from\s+)?|\bimport\s*\(\s*)(['"])([^'"]+)\2/g,
          function(full, prefix, quote, spec) {
            const resolved = normalizeRel(baseDir, spec);
            if (!resolved) return full;
            const childUrl = buildModuleBlobUrl(resolved);
            return childUrl ? prefix + quote + childUrl + quote : full;
          },
        );
        const blobUrl = savedCreateObjectURL(
          new savedBlob([source], { type: 'text/javascript' }),
        );
        urlCache.set(path, blobUrl);
        createdUrls.push(blobUrl);
        return blobUrl;
      }

      let appBlobUrl = null;
      if (typeof msg.entryPath === 'string' && fileMap.has(msg.entryPath.replace(/^\/+/, ''))) {
        appBlobUrl = buildModuleBlobUrl(msg.entryPath.replace(/^\/+/, ''));
      } else if (typeof msg.entryCode === 'string' && msg.entryCode.length > 0) {
        appBlobUrl = savedCreateObjectURL(
          new savedBlob([msg.entryCode], { type: 'text/javascript' }),
        );
        createdUrls.push(appBlobUrl);
      } else {
        throw new Error('missing worker entry module');
      }

      port.postMessage({ type: 'spacekernel:worker-prelude-ready' });
      try {
        await import(appBlobUrl);
      } finally {
        for (const u of createdUrls) {
          try { savedRevokeObjectURL(u); } catch (_) {}
        }
      }
    } catch (err) {
      for (const u of createdUrls) {
        try { savedRevokeObjectURL(u); } catch (_) {}
      }
      try {
        port.postMessage({
          type: 'spacekernel:worker-init-error',
          message: err && err.message ? String(err.message) : String(err),
        });
      } catch (_) {}
    }
  };
})();
''';
}

/// Builds the strictly opaque Web bootstrap `srcdoc` HTML loaded inside a hidden
/// `<iframe sandbox="allow-scripts" referrerpolicy="no-referrer" inert>`.
///
/// The bootstrap iframe executes ZERO application code: it receives a single
/// control `MessagePort` from the Stage, spawns an isolated classic
/// `DedicatedWorker` running [buildIsolatedWorkerPreludeJs] (classic bootstrap
/// avoids Chromium's opaque-origin CORS rejection of module `blob:null/...`
/// worker scripts while still loading the app's ES module graph via dynamic
/// `import()`), revokes the prelude blob URL once loaded, and exclusively owns
/// `worker.terminate()` so even a busy-looping worker can be hard-killed in
/// milliseconds.
String buildWebWorkerBootstrapHtml({
  required String bootNonce,
  required String attachNonce,
  required String workerId,
}) {
  final csp =
      "default-src 'none'; "
      "base-uri 'none'; "
      "form-action 'none'; "
      "script-src 'nonce-$bootNonce' blob: 'wasm-unsafe-eval'; "
      "worker-src blob:; "
      "child-src blob:; "
      "connect-src 'none'; "
      "frame-src 'none'; "
      "object-src 'none';";

  final preludeJson = jsonEncode(buildIsolatedWorkerPreludeJs());
  final cfgJson = jsonEncode(<String, Object?>{
    'attachNonce': attachNonce,
    'workerId': workerId,
  });

  final js = '''
(function(cfg, preludeSource) {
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
        worker = new Worker(preludeUrl, {
          name: cfg.workerId,
        });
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
})($cfgJson, $preludeJson);
''';

  return '<!doctype html><html><head>'
      '<meta charset="utf-8" />'
      '<meta http-equiv="Content-Security-Policy" content="$csp" />'
      '<script nonce="$bootNonce">\n${_escapeInlineScript(js)}\n</script>'
      '</head><body></body></html>';
}

/// Builds the zero-app-code Native loopback bootstrap HTML served at
/// `GET /_spacekernel/worker-boot/<secret>` on the Worker's dedicated loopback
/// port.
///
/// The bootstrap document:
/// - Runs ZERO userland code;
/// - Spawns `new Worker(workerEntryUrl, { type: 'module' })` whose HTTP response
///   enforces [kNativeWorkerScriptCsp] (`worker-src 'none'; child-src 'none'; connect-src 'none'`);
/// - Proxies Worker `MessagePort` RPCs and WebSocket push events to its own
///   per-PID `LocalOriginServer` while keeping `X-SpaceKernel-Token` out of the
///   Worker's reach;
/// - Exclusively holds `worker.terminate()` triggered by an origin- & token-
///   authenticated `spacekernel:worker-terminate` message from the Stage.
String buildNativeWorkerBootstrapHtml({
  required String scriptNonce,
  required String workerEntryUrl,
  required String appEntryUrl,
  required String workerId,
  required int stagePort,
  required int ownPort,
  required String rpcToken,
  required String terminateToken,
  required Map<String, Object?> meta,
}) {
  final cfgJson = jsonEncode(<String, Object?>{
    'workerEntryUrl': workerEntryUrl,
    'appEntryUrl': appEntryUrl,
    'workerId': workerId,
    'stageOrigin': 'http://localhost:$stagePort',
    'rpcUrl': 'http://localhost:$ownPort/_spacekernel/rpc',
    'wsUrl': 'ws://localhost:$ownPort/_spacekernel/events',
    'rpcToken': rpcToken,
    'terminateToken': terminateToken,
    'meta': meta,
  });

  final js = '''
(function(cfg) {
  'use strict';
  try { if (document.currentScript) document.currentScript.remove(); } catch (_) {}
  const FRAME_MIME = 'application/x-spacekernel-frame';
  let worker = null;
  let ws = null;
  let rpcPort = null;
  let terminated = false;

  function encodeFrame(header, payload) {
    const headerBytes = new TextEncoder().encode(JSON.stringify(header));
    const out = new Uint8Array(4 + headerBytes.length + payload.length);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, headerBytes.length, false);
    out.set(headerBytes, 4);
    out.set(payload, 4 + headerBytes.length);
    return out;
  }

  function decodeFrame(buf) {
    const u8 = new Uint8Array(buf);
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const metaLen = dv.getUint32(0, false);
    const header = JSON.parse(new TextDecoder().decode(u8.subarray(4, 4 + metaLen)));
    const payload = u8.slice(4 + metaLen);
    return { header: header, payload: payload };
  }

  function extractBinaryParam(params) {
    if (!params || typeof params !== 'object') return null;
    for (const k of ['bytes', 'data', 'input']) {
      const v = params[k];
      if (v instanceof Uint8Array) {
        const rest = Object.assign({}, params);
        delete rest[k];
        return { key: k, bytes: v, params: rest };
      }
      if (v instanceof ArrayBuffer) {
        const rest = Object.assign({}, params);
        delete rest[k];
        return { key: k, bytes: new Uint8Array(v), params: rest };
      }
    }
    return null;
  }

  function killWorker() {
    if (terminated) return;
    terminated = true;
    const w = worker;
    worker = null;
    if (w) {
      try { w.terminate(); } catch (_) {}
    }
    if (ws) {
      try { ws.close(); } catch (_) {}
      ws = null;
    }
    if (rpcPort) {
      try { rpcPort.close(); } catch (_) {}
      rpcPort = null;
    }
    try {
      window.parent.postMessage(
        { type: 'spacekernel:worker-terminated', workerId: cfg.workerId },
        cfg.stageOrigin,
      );
    } catch (_) {}
  }

  window.addEventListener('message', function(ev) {
    if (ev.source !== window.parent || ev.origin !== cfg.stageOrigin) return;
    const msg = ev.data;
    if (
      msg &&
      msg.type === 'spacekernel:worker-terminate' &&
      msg.token === cfg.terminateToken
    ) {
      killWorker();
    }
  });

  async function forwardRpc(msg) {
    if (terminated || !rpcPort) return;
    const id = msg.id;
    const method = String(msg.method || '');
    const params = msg.params && typeof msg.params === 'object' ? msg.params : {};
    const connectionId =
      typeof msg.connectionId === 'string' ? msg.connectionId : undefined;
    try {
      const bin = extractBinaryParam(params);
      let resp;
      if (bin) {
        const header = {
          method: method,
          params: bin.params,
          binaryKey: bin.key,
        };
        if (connectionId) header.connectionId = connectionId;
        resp = await fetch(cfg.rpcUrl, {
          method: 'POST',
          headers: {
            'Content-Type': FRAME_MIME,
            'X-SpaceKernel-Token': cfg.rpcToken,
          },
          body: encodeFrame(header, bin.bytes),
        });
      } else {
        const body = { method: method, params: params };
        if (connectionId) body.connectionId = connectionId;
        resp = await fetch(cfg.rpcUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-SpaceKernel-Token': cfg.rpcToken,
          },
          body: JSON.stringify(body),
        });
      }
      if (terminated || !rpcPort) return;
      const ct = (resp.headers.get('content-type') || '').toLowerCase();
      if (ct.includes(FRAME_MIME)) {
        const framed = decodeFrame(await resp.arrayBuffer());
        const res = framed.header.result;
        if (framed.header.ok) {
          if (res && typeof res === 'object' && framed.header.binaryKey) {
            res[framed.header.binaryKey] = framed.payload;
          }
          rpcPort.postMessage(
            { id: id, ok: true, result: framed.header.binaryKey ? res : framed.payload },
            [framed.payload.buffer],
          );
        } else {
          rpcPort.postMessage({
            id: id,
            ok: false,
            errorCode: framed.header.errorCode || 'Internal',
            errorMessage: framed.header.errorMessage || framed.header.error || 'rpc failed',
          });
        }
        return;
      }
      const json = await resp.json();
      rpcPort.postMessage(Object.assign({ id: id }, json));
    } catch (err) {
      if (terminated || !rpcPort) return;
      rpcPort.postMessage({
        id: id,
        ok: false,
        errorCode: 'Internal',
        errorMessage: err && err.message ? String(err.message) : String(err),
      });
    }
  }

  function connectEvents() {
    if (terminated) return;
    try {
      ws = new WebSocket(cfg.wsUrl);
      ws.onopen = function() {
        try { ws.send(JSON.stringify({ type: 'auth', token: cfg.rpcToken })); } catch (_) {}
      };
      ws.onmessage = function(ev) {
        if (terminated || !rpcPort || typeof ev.data !== 'string') return;
        try {
          const parsed = JSON.parse(ev.data);
          if (parsed && typeof parsed.event === 'string') {
            rpcPort.postMessage(parsed);
          }
        } catch (_) {}
      };
    } catch (_) {}
  }

  const ch = new MessageChannel();
  rpcPort = ch.port1;
  rpcPort.onmessage = function(ev) {
    const msg = ev && ev.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'spacekernel:worker-prelude-ready' || msg.type === 'spacekernel:worker-init-error') {
      try {
        window.parent.postMessage(
          Object.assign({ workerId: cfg.workerId }, msg),
          cfg.stageOrigin,
        );
      } catch (_) {}
      return;
    }
    if (msg.id !== undefined) {
      void forwardRpc(msg);
    }
  };
  rpcPort.start();
  connectEvents();

  worker = new Worker(cfg.workerEntryUrl, { type: 'module', name: cfg.workerId });
  worker.onerror = function(errEv) {
    try {
      window.parent.postMessage(
        {
          type: 'spacekernel:worker-error',
          workerId: cfg.workerId,
          message: errEv && errEv.message ? String(errEv.message) : 'worker error',
        },
        cfg.stageOrigin,
      );
    } catch (_) {}
  };
  worker.postMessage(
    {
      type: 'spacekernel:worker-init',
      port: ch.port2,
      meta: cfg.meta,
      entryUrl: cfg.appEntryUrl,
    },
    [ch.port2],
  );
})($cfgJson);
''';

  return '<!doctype html><html><head>'
      '<meta charset="utf-8" />'
      '<script nonce="$scriptNonce">\n${_escapeInlineScript(js)}\n</script>'
      '</head><body></body></html>';
}
