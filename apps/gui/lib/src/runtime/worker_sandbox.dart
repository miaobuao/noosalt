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
    const srvEventListeners = new Map();
    const activeClientStreams = new Map();
    const earlyClientFrames = new Map();
    const serveHandlers = new Map();
    const serverContexts = new Map();
    const serverCallAborts = new Map();
    const pendingAckByConn = new Map();

    function toBytes(raw) {
      if (raw instanceof Uint8Array) return raw;
      if (raw instanceof ArrayBuffer) return new Uint8Array(raw);
      if (ArrayBuffer.isView(raw)) {
        return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
      }
      if (typeof raw === 'string' && raw.length > 0) {
        const bin = atob(raw);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
      }
      return new Uint8Array(0);
    }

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

    function makeErr(code, message) {
      const err = new Error(message || 'worker host rpc failed');
      err.code = String(code || 'Internal');
      return err;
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
          reject(makeErr('Cancelled', 'operation aborted'));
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
            reject(makeErr('Cancelled', 'operation aborted'));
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

    function scheduleAck(connectionId, byteCount) {
      const cur = pendingAckByConn.get(connectionId) || { frames: 0, bytes: 0 };
      cur.frames += 1;
      cur.bytes += byteCount;
      if (cur.frames >= 16 || cur.bytes >= 256 * 1024) {
        pendingAckByConn.delete(connectionId);
        call('srv.ack', {
          connectionId: connectionId,
          frameCount: cur.frames,
          byteCount: cur.bytes,
        }).catch(function() {});
      } else {
        pendingAckByConn.set(connectionId, cur);
      }
    }

    function normalizeReply(val) {
      if (val === undefined || val === null) return { data: null };
      if (typeof val === 'object' && ('data' in val || 'bytes' in val || 'handles' in val)) {
        const r = {};
        if ('data' in val) r.data = val.data;
        if (val.bytes !== undefined) r.bytes = toBytes(val.bytes);
        if (Array.isArray(val.handles)) r.handles = val.handles;
        return r;
      }
      return { data: val };
    }

    function applyClientFrame(entry, kind, rawData, payload) {
      const key = entry.connectionId + ':' + entry.callId;
      if (kind === 'srv.chunk') {
        entry.pushChunk({
          data: rawData.data,
          bytes: payload.byteLength > 0 ? payload : undefined,
        });
        return;
      }
      if (kind === 'srv.reply') {
        activeClientStreams.delete(key);
        entry.cleanup();
        entry.resolveReply({
          data: rawData.data,
          bytes: payload.byteLength > 0 ? payload : undefined,
          handles: Array.isArray(rawData.handles) ? rawData.handles : [],
        });
        return;
      }
      if (kind === 'srv.error') {
        activeClientStreams.delete(key);
        entry.cleanup();
        entry.rejectError(makeErr(rawData.errorCode || 'Internal', rawData.message || 'service error'));
      }
    }

    function makeServerCtx(connectionId, contract, caller) {
      return {
        connectionId: connectionId,
        contract: contract,
        caller: caller || {},
        emit: function(eventName, data, bytes) {
          const p = {
            connectionId: connectionId,
            event: String(eventName || ''),
            data: data === undefined ? null : data,
          };
          if (bytes !== undefined) p.bytes = toBytes(bytes);
          return call('srv.emit', p);
        },
      };
    }

    async function runServerCall(handler, ctx, callId, methodName, callParams, handles, callDepth, payload) {
      const abortKey = ctx.connectionId + ':' + callId;
      const ac = new AbortController();
      serverCallAborts.set(abortKey, ac);
      const req = Object.assign({}, ctx, {
        callId: callId,
        method: methodName,
        params: callParams || {},
        bytes: payload.byteLength > 0 ? payload : undefined,
        handles: Array.isArray(handles) ? handles : [],
        callDepth: typeof callDepth === 'number' ? callDepth : 1,
        signal: ac.signal,
      });
      try {
        const ret = handler.onCall(req);
        if (ret && typeof ret === 'object' && typeof ret[Symbol.asyncIterator] === 'function') {
          const iter = ret[Symbol.asyncIterator]();
          let finalReply = { data: null };
          while (true) {
            if (ac.signal.aborted) {
              try { if (iter.return) await iter.return(); } catch (_) {}
              return;
            }
            const step = await iter.next();
            if (ac.signal.aborted) return;
            if (step.done) {
              finalReply = normalizeReply(step.value);
              break;
            }
            const chunk = step.value && typeof step.value === 'object' ? step.value : { data: step.value };
            const cp = {
              connectionId: ctx.connectionId,
              callId: callId,
              data: chunk.data === undefined ? null : chunk.data,
            };
            if (chunk.bytes !== undefined) cp.bytes = toBytes(chunk.bytes);
            await call('srv.callChunk', cp);
          }
          if (ac.signal.aborted) return;
          const rp = {
            connectionId: ctx.connectionId,
            callId: callId,
            data: finalReply.data === undefined ? null : finalReply.data,
          };
          if (finalReply.bytes !== undefined) rp.bytes = toBytes(finalReply.bytes);
          if (finalReply.handles && finalReply.handles.length > 0) rp.handles = finalReply.handles;
          await call('srv.callReply', rp);
        } else {
          const awaited = await ret;
          if (ac.signal.aborted) return;
          const finalReply = normalizeReply(awaited);
          const rp = {
            connectionId: ctx.connectionId,
            callId: callId,
            data: finalReply.data === undefined ? null : finalReply.data,
          };
          if (finalReply.bytes !== undefined) rp.bytes = toBytes(finalReply.bytes);
          if (finalReply.handles && finalReply.handles.length > 0) rp.handles = finalReply.handles;
          await call('srv.callReply', rp);
        }
      } catch (err) {
        if (ac.signal.aborted) return;
        await call('srv.callError', {
          connectionId: ctx.connectionId,
          callId: callId,
          errorCode: (err && err.code) ? String(err.code) : 'Internal',
          message: (err && err.message) ? String(err.message) : String(err),
        }).catch(function() {});
      } finally {
        serverCallAborts.delete(abortKey);
      }
    }

    function handleSrvEvent(evPayload) {
      const connectionId = typeof evPayload.connectionId === 'string' ? evPayload.connectionId : '';
      if (!connectionId) return;
      const serviceId = typeof evPayload.serviceId === 'string' ? evPayload.serviceId : '';
      const rawData = evPayload.data && typeof evPayload.data === 'object' ? evPayload.data : {};
      const payload = evPayload.payload !== undefined
        ? toBytes(evPayload.payload)
        : evPayload.payloadBase64 !== undefined
          ? toBytes(evPayload.payloadBase64)
          : new Uint8Array(0);
      const kind = typeof rawData.kind === 'string' ? rawData.kind : '';

      if (kind === 'srv.connected') {
        const contract = typeof rawData.contract === 'string' ? rawData.contract : serviceId;
        const ctx = makeServerCtx(connectionId, contract, rawData.caller);
        serverContexts.set(connectionId, ctx);
        const handler = serveHandlers.get(contract);
        if (handler && typeof handler.onConnect === 'function') {
          try { Promise.resolve(handler.onConnect(ctx)).catch(function() {}); } catch (_) {}
        }
        return;
      }
      if (kind === 'srv.call') {
        scheduleAck(connectionId, payload.byteLength);
        const handler = serveHandlers.get(serviceId);
        const callId = typeof rawData.callId === 'string' ? rawData.callId : '';
        const ctx = serverContexts.get(connectionId) || makeServerCtx(connectionId, serviceId, rawData.caller);
        serverContexts.set(connectionId, ctx);
        if (!handler) {
          call('srv.callError', {
            connectionId: connectionId,
            callId: callId,
            errorCode: 'NotFound',
            message: 'no handler registered for ' + serviceId,
          }).catch(function() {});
          return;
        }
        void runServerCall(
          handler,
          ctx,
          callId,
          String(rawData.method || ''),
          rawData.params || {},
          rawData.handles || [],
          rawData.callDepth || 1,
          payload,
        );
        return;
      }
      if (kind === 'srv.cancel') {
        const callId = typeof rawData.callId === 'string' ? rawData.callId : '';
        const ac = serverCallAborts.get(connectionId + ':' + callId);
        if (ac) ac.abort();
        return;
      }
      if (kind === 'srv.chunk' || kind === 'srv.reply' || kind === 'srv.error') {
        if (kind === 'srv.chunk') scheduleAck(connectionId, payload.byteLength);
        const callId = typeof rawData.callId === 'string' ? rawData.callId : '';
        const key = connectionId + ':' + callId;
        const active = activeClientStreams.get(key);
        if (active) {
          applyClientFrame(active, kind, rawData, payload);
        } else if (callId) {
          const list = earlyClientFrames.get(key) || [];
          list.push({ kind: kind, rawData: rawData, payload: payload });
          earlyClientFrames.set(key, list);
        }
        return;
      }
      if (kind === 'srv.disconnected') {
        const reason = typeof rawData.reason === 'string' ? rawData.reason : 'disconnected';
        const prefix = connectionId + ':';
        for (const [k, ac] of Array.from(serverCallAborts.entries())) {
          if (k.startsWith(prefix)) {
            ac.abort();
            serverCallAborts.delete(k);
          }
        }
        const ctx = serverContexts.get(connectionId);
        if (ctx) {
          serverContexts.delete(connectionId);
          const handler = serveHandlers.get(ctx.contract);
          if (handler && typeof handler.onDisconnect === 'function') {
            try { Promise.resolve(handler.onDisconnect(ctx, reason)).catch(function() {}); } catch (_) {}
          }
        }
        for (const [k, s] of Array.from(activeClientStreams.entries())) {
          if (s.connectionId === connectionId) {
            activeClientStreams.delete(k);
            s.cleanup();
            s.rejectError(makeErr('Cancelled', reason));
          }
        }
        pendingAckByConn.delete(connectionId);
      }
      if (kind === 'srv.emit') {
        scheduleAck(connectionId, payload.byteLength);
      }
      const set = srvEventListeners.get(connectionId);
      if (set) {
        const ev = {
          connectionId: connectionId,
          serviceId: serviceId,
          channel: rawData.channel || rawData.event,
          payload: payload,
          raw: rawData,
        };
        for (const fn of Array.from(set)) {
          try { fn(ev); } catch (_) {}
        }
      }
    }

    port.onmessage = function(ev) {
      const msg = ev && ev.data;
      if (!msg || typeof msg !== 'object') return;
      if (msg.event && typeof msg.event === 'string') {
        if (msg.event === 'srv-event') {
          handleSrvEvent(msg.payload || msg);
        }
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
          entry.reject(makeErr(msg.errorCode || 'Internal', msg.errorMessage || msg.error));
        }
      }
    };
    if (typeof port.start === 'function') {
      port.start();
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

    const srvApi = Object.freeze({
      listInstances: function(contract, opts) {
        return call('srv.listInstances', { contract: contract }, opts);
      },
      connect: async function(target, opts) {
        const normalized = typeof target === 'string'
          ? { kind: 'contract', contract: target }
          : target;
        const p = { target: normalized };
        if (opts && opts.versionRange) p.versionRange = opts.versionRange;
        const res = await call('srv.connect', p, opts);
        const connectionId = res.connectionId;
        const serviceId = res.serviceId;
        const endpointKind = res.endpointKind === 'userland' ? 'userland' : 'kernel';

        function startStream(method, params, callOptions) {
          const chunkQueue = [];
          let chunkWaiter = null;
          let chunkRejecter = null;
          let done = false;
          let terminalError = null;
          let resolveResult, rejectResult, resolveCallId, rejectCallId;
          const resultPromise = new Promise(function(resolve, reject) {
            resolveResult = resolve;
            rejectResult = reject;
          });
          resultPromise.catch(function() {});
          const callIdPromise = new Promise(function(resolve, reject) {
            resolveCallId = resolve;
            rejectCallId = reject;
          });
          callIdPromise.catch(function() {});

          let boundCallId = null;
          let cancelled = false;
          const sig = callOptions && callOptions.signal;
          let onAbort = null;
          function cleanup() {
            if (sig && onAbort) {
              try { sig.removeEventListener('abort', onAbort); } catch (_) {}
              onAbort = null;
            }
          }
          function finishErr(err) {
            if (done) return;
            done = true;
            terminalError = err;
            if (chunkRejecter) {
              const r = chunkRejecter;
              chunkWaiter = null;
              chunkRejecter = null;
              r(err);
            }
            rejectResult(err);
          }
          function finishOk(reply) {
            if (done) return;
            done = true;
            if (chunkWaiter) {
              const w = chunkWaiter;
              chunkWaiter = null;
              chunkRejecter = null;
              w({ value: undefined, done: true });
            }
            resolveResult(reply);
          }
          function pushChunk(c) {
            if (done) return;
            if (chunkWaiter) {
              const w = chunkWaiter;
              chunkWaiter = null;
              chunkRejecter = null;
              w({ value: c, done: false });
            } else {
              chunkQueue.push(c);
            }
          }
          async function cancelCall() {
            if (cancelled || done) return;
            cancelled = true;
            cleanup();
            if (boundCallId) {
              activeClientStreams.delete(connectionId + ':' + boundCallId);
              await call('srv.callCancel', { connectionId: connectionId, callId: boundCallId }).catch(function() {});
            }
            finishErr(makeErr('Cancelled', 'operation cancelled'));
          }
          if (sig && sig.aborted) {
            void cancelCall();
          } else if (sig && typeof sig.addEventListener === 'function') {
            onAbort = function() { void cancelCall(); };
            sig.addEventListener('abort', onAbort, { once: true });
          }

          if (endpointKind === 'kernel') {
            resolveCallId('kernel');
            const rp = Object.assign({}, params || {});
            if (callOptions && callOptions.bytes !== undefined) rp.bytes = toBytes(callOptions.bytes);
            call(method, rp, Object.assign({}, callOptions || {}, { connectionId: connectionId })).then(
              function(v) { cleanup(); finishOk({ data: v, handles: [] }); },
              function(e) { cleanup(); finishErr(e); },
            );
          } else {
            const rp = { connectionId: connectionId, method: method, params: params || {} };
            if (callOptions && Array.isArray(callOptions.handles) && callOptions.handles.length > 0) {
              rp.handles = callOptions.handles;
            }
            if (callOptions && callOptions.bytes !== undefined) rp.bytes = toBytes(callOptions.bytes);
            call('srv.call', rp, callOptions).then(
              function(resp) {
                const cid = resp && typeof resp.callId === 'string' ? resp.callId : '';
                if (!cid) {
                  cleanup();
                  const e = makeErr('Internal', 'missing callId');
                  rejectCallId(e);
                  finishErr(e);
                  return;
                }
                boundCallId = cid;
                resolveCallId(cid);
                if (cancelled) {
                  call('srv.callCancel', { connectionId: connectionId, callId: cid }).catch(function() {});
                  return;
                }
                const key = connectionId + ':' + cid;
                const entry = {
                  connectionId: connectionId,
                  callId: cid,
                  pushChunk: pushChunk,
                  resolveReply: finishOk,
                  rejectError: finishErr,
                  cleanup: cleanup,
                };
                activeClientStreams.set(key, entry);
                const buffered = earlyClientFrames.get(key);
                if (buffered) {
                  earlyClientFrames.delete(key);
                  for (const f of buffered) applyClientFrame(entry, f.kind, f.rawData, f.payload);
                }
              },
              function(e) { cleanup(); rejectCallId(e); finishErr(e); },
            );
          }

          return {
            callId: callIdPromise,
            result: resultPromise,
            cancel: cancelCall,
            [Symbol.asyncIterator]: function() {
              return {
                next: function() {
                  if (chunkQueue.length > 0) return Promise.resolve({ value: chunkQueue.shift(), done: false });
                  if (terminalError) return Promise.reject(terminalError);
                  if (done) return Promise.resolve({ value: undefined, done: true });
                  return new Promise(function(resolve, reject) {
                    chunkWaiter = resolve;
                    chunkRejecter = reject;
                  });
                },
                return: async function() {
                  await cancelCall();
                  return { value: undefined, done: true };
                },
              };
            },
          };
        }

        async function disconnect() {
          srvEventListeners.delete(connectionId);
          pendingAckByConn.delete(connectionId);
          for (const [k, s] of Array.from(activeClientStreams.entries())) {
            if (s.connectionId === connectionId) {
              activeClientStreams.delete(k);
              s.cleanup();
              s.rejectError(makeErr('Cancelled', 'connection closed'));
            }
          }
          await call('srv.disconnect', { connectionId: connectionId });
        }

        return {
          serviceId: serviceId,
          connectionId: connectionId,
          endpointKind: endpointKind,
          providerPid: res.providerPid,
          providerAppId: res.providerAppId,
          call: function(m, prm, o) { return startStream(m, prm, o).result; },
          callStream: startStream,
          onEvent: function(fn) {
            if (typeof fn !== 'function') return function() {};
            let set = srvEventListeners.get(connectionId);
            if (!set) { set = new Set(); srvEventListeners.set(connectionId, set); }
            set.add(fn);
            return function() { set.delete(fn); };
          },
          disconnect: disconnect,
          close: disconnect,
        };
      },
      serve: async function(contract, handler, opts) {
        serveHandlers.set(contract, handler);
        try {
          await call('srv.ready', { contracts: [contract] }, opts);
        } catch (err) {
          serveHandlers.delete(contract);
          throw err;
        }
        return async function() {
          serveHandlers.delete(contract);
          await call('srv.unready', { contracts: [contract] });
        };
      },
    });

    const sdk = Object.freeze({
      meta: Object.freeze(Object.assign({}, meta || {})),
      call: call,
      on: on,
      srv: srvApi,
      vfs: Object.freeze({
        stat: (path) => call('vfs.stat', { path }),
        readdir: (path) => call('vfs.readdir', { path }),
        read: (path) => call('vfs.read', { path, encoding: 'utf8' }),
        readText: (path) => call('vfs.read', { path, encoding: 'utf8' }).then((r) => (r && typeof r.text === 'string' ? r.text : '')),
        readBytes: (path) => call('vfs.read', { path, encoding: 'bytes' }).then((r) => toBytes(r && r.bytes !== undefined ? r.bytes : r)),
        write: (path, data, opts) => {
          const p = typeof data === 'string' ? { path, text: data } : { path, bytes: toBytes(data) };
          if (opts && opts.writePolicy) p.writePolicy = opts.writePolicy;
          return call('vfs.write', p);
        },
        writeText: (path, text, opts) => {
          const p = { path, text };
          if (opts && opts.writePolicy) p.writePolicy = opts.writePolicy;
          return call('vfs.write', p);
        },
        writeBytes: (path, bytes, opts) => {
          const p = { path, bytes: toBytes(bytes) };
          if (opts && opts.writePolicy) p.writePolicy = opts.writePolicy;
          return call('vfs.write', p);
        },
        open: (path, opts) => call('vfs.open', { path, writable: Boolean(opts && opts.writable) }),
        readRange: (handleId, offset, len) => call('vfs.readRange', { handleId, offset, len }),
        close: (handleId) => call('vfs.close', { handleId }),
        remove: (path) => call('vfs.remove', { path }),
        mkdir: (path, opts) => {
          const p = { path };
          if (opts && opts.writePolicy) p.writePolicy = opts.writePolicy;
          return call('vfs.mkdir', p);
        },
        createLog: (path, opts) => call('vfs.createLog', Object.assign({ path }, opts || {})),
        appendLog: (path, content) => {
          const p = typeof content === 'string' ? { path, text: content } : { path, bytes: toBytes(content) };
          return call('vfs.appendLog', p);
        },
        mutateLog: (path, ownerHex, nonceHex, parentRecordHexes, op) => {
          const p = { path, ownerHex, nonceHex, parentRecordHexes: Array.isArray(parentRecordHexes) ? parentRecordHexes : [], kind: op && op.kind ? op.kind : 'Redact' };
          if (op && op.kind === 'Edit') {
            if (typeof op.body === 'string') p.text = op.body;
            else p.bytes = toBytes(op.body);
          }
          return call('vfs.mutateLog', p);
        },
        readLog: (path, opts) => call('vfs.readLog', Object.assign({ path }, opts || {})),
      }),
      media: Object.freeze({
        sanitizeRaster: (bytes, bounds) => call('media.sanitizeRaster', Object.assign({ bytes: toBytes(bytes) }, bounds ? { bounds } : {})),
        readSafeImage: (path, bounds) => call('media.readSafeImage', Object.assign({ path }, bounds ? { bounds } : {})),
      }),
      spaces: Object.freeze({
        list: () => call('spaces.list', {}),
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
          /(\b(?:import|export)\s*(?:[^'"`;]*?\bfrom\s*)?|\bimport\s*\(\s*)(['"])([^'"]+)\2/g,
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
