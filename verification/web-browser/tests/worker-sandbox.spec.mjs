import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "@playwright/test";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

/**
 * Extracts the exact production worker prelude JS and Native Worker CSP header
 * directly from `apps/gui/lib/src/runtime/worker_sandbox.dart` so browser tests
 * execute the real production sandbox prelude with zero drift.
 */
function loadProductionWorkerSandboxPieces() {
  const dartSrc = fs.readFileSync(
    path.join(REPO_ROOT, "apps/gui/lib/src/runtime/worker_sandbox.dart"),
    "utf8",
  );
  const preludeMatch = dartSrc.match(
    /String buildIsolatedWorkerPreludeJs\(\)\s*\{\s*return r'''([\s\S]*?)''';/,
  );
  assert(preludeMatch, "failed to extract buildIsolatedWorkerPreludeJs from worker_sandbox.dart");
  const cspMatch = dartSrc.match(
    /const String kNativeWorkerScriptCsp =\s*((?:"[^"]*"\s*)+);/,
  );
  assert(cspMatch, "failed to extract kNativeWorkerScriptCsp from worker_sandbox.dart");
  const nativeWorkerCsp = [...cspMatch[1].matchAll(/"([^"]*)"/g)]
    .map((m) => m[1])
    .join("");
  return { preludeJs: preludeMatch[1], nativeWorkerCsp };
}

function buildWebBootstrapSrcdoc({ bootNonce, attachNonce, workerId, preludeJs }) {
  const csp = [
    "default-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    `script-src 'nonce-${bootNonce}' blob: 'wasm-unsafe-eval'`,
    "worker-src blob:",
    "child-src blob:",
    "connect-src 'none'",
    "frame-src 'none'",
    "object-src 'none'",
  ].join("; ") + ";";

  const cfg = JSON.stringify({ attachNonce, workerId });
  const preludeJson = JSON.stringify(preludeJs);
  const js = `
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
    if (w) { try { w.terminate(); } catch (_) {} }
    try { ctrlPort.postMessage({ type: 'spacekernel:worker-terminated', workerId: cfg.workerId }); } catch (_) {}
    try { ctrlPort.close(); } catch (_) {}
  }
  ctrlPort.onmessage = function(ev) {
    const msg = ev && ev.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'spacekernel:worker-terminate') { killWorker(); return; }
    if (msg.type === 'spacekernel:worker-start') {
      if (terminated || worker) return;
      const rpcPort = msg.rpcPort;
      preludeUrl = URL.createObjectURL(new Blob([preludeSource], { type: 'text/javascript' }));
      worker = new Worker(preludeUrl, { name: cfg.workerId });
      worker.onmessage = function(wev) {
        if (wev && wev.data && wev.data.type === 'spacekernel:prelude-loaded') {
          revokePreludeUrl();
          if (worker) worker.onmessage = null;
        }
      };
      worker.onerror = function(errEv) {
        revokePreludeUrl();
        console.error('[boot worker.onerror]', errEv && errEv.message, errEv);
      };
      worker.postMessage({
        type: 'spacekernel:worker-init',
        port: rpcPort,
        meta: msg.meta || {},
        entryPath: msg.entryPath || '',
        entryCode: msg.entryCode || '',
        files: Array.isArray(msg.files) ? msg.files : [],
      }, [rpcPort]);
      ctrlPort.postMessage({ type: 'spacekernel:worker-spawned', workerId: cfg.workerId });
    }
  };
  ctrlPort.start();
  window.parent.postMessage({
    type: 'spacekernel:worker-attach',
    attachNonce: cfg.attachNonce,
    workerId: cfg.workerId,
  }, '*', [ctrlCh.port2]);
})(${cfg}, ${preludeJson});
`;
  return `<!doctype html><html><head><meta charset="utf-8" /><meta http-equiv="Content-Security-Policy" content="${csp}" /><script nonce="${bootNonce}">${js.replace(/<\/(script)/gi, "<\\/$1")}</script></head><body></body></html>`;
}

async function startTempServer(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return { server, port: addr.port, origin: `http://127.0.0.1:${addr.port}` };
}

test("Web opaque srcdoc bootstrap + prelude DedicatedWorker isolates origin, blocks nested workers & egress, and hard-kills busy loops", async ({
  page,
}) => {
  const { preludeJs } = loadProductionWorkerSandboxPieces();
  const stageSrv = await startTempServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><body><div id='stage'></div></body></html>");
  });
  const externalProbeRequests = [];
  const externalSrv = await startTempServer((req, res) => {
    externalProbeRequests.push(req.url);
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("leak");
  });

  try {
    await page.goto(stageSrv.origin);
    const networkOut = [];
    page.on("request", (req) => {
      if (req.url().startsWith(externalSrv.origin)) {
        networkOut.push(req.url());
      }
    });

    const helperCode = `export const computedFromSibling = (a, b) => a * b;`;
    const probeWorkerCode = `
      import { computedFromSibling } from './lib/math.js';
      const report = {
        origin: String(self.origin),
        importedValue: computedFromSibling(6, 7),
        workerBlocked: typeof Worker === 'undefined',
        sharedWorkerBlocked: typeof SharedWorker === 'undefined',
        importScriptsBlocked: typeof importScripts === 'undefined',
        fetchBlocked: typeof fetch === 'undefined',
        xhrBlocked: typeof XMLHttpRequest === 'undefined',
        wsBlocked: typeof WebSocket === 'undefined',
        esBlocked: typeof EventSource === 'undefined',
        wtBlocked: typeof WebTransport === 'undefined',
        idbBlocked: typeof indexedDB === 'undefined',
        cachesBlocked: typeof caches === 'undefined',
        bcBlocked: typeof BroadcastChannel === 'undefined',
        nestedWorkerThrew: false,
        egressThrew: false,
        rpcReply: null,
      };
      try { new Worker('data:text/javascript,1'); } catch (_) { report.nestedWorkerThrew = true; }
      try { await fetch(${JSON.stringify(`${externalSrv.origin}/probe`)}); } catch (_) { report.egressThrew = true; }
      report.rpcReply = await globalThis.spacekernel.call('worker.report', report);
    `;
    const probeFiles = [
      {
        path: "worker/main.js",
        mime: "text/javascript",
        base64: Buffer.from(probeWorkerCode, "utf8").toString("base64"),
      },
      {
        path: "worker/lib/math.js",
        mime: "text/javascript",
        base64: Buffer.from(helperCode, "utf8").toString("base64"),
      },
    ];

    const probeSrcdoc = buildWebBootstrapSrcdoc({
      bootNonce: "pw_boot_nonce_1",
      attachNonce: "pw_attach_nonce_1",
      workerId: "wrk_probe_1",
      preludeJs,
    });
    const spinSrcdoc = buildWebBootstrapSrcdoc({
      bootNonce: "pw_boot_nonce_2",
      attachNonce: "pw_attach_nonce_2",
      workerId: "wrk_spin_2",
      preludeJs,
    });

    const result = await page.evaluate(
      async ({ probeSrcdoc, probeFiles, spinSrcdoc }) => {
        window.localStorage.setItem("__stage_secret__", "top-secret-stage");

        function mountIsolatedWorker(srcdoc, attachNonce, workerId, { entryPath = "", entryCode = "", files = [] }) {
          return new Promise((resolve, reject) => {
            const iframe = document.createElement("iframe");
            iframe.setAttribute("sandbox", "allow-scripts");
            iframe.setAttribute("referrerpolicy", "no-referrer");
            iframe.style.display = "none";
            iframe.inert = true;

            let ctrlPort = null;
            let rpcPort = null;
            let rpcReport = null;
            let resolveReport = null;
            const reportPromise = new Promise((r) => {
              resolveReport = r;
            });

            const onMsg = (ev) => {
              const d = ev.data;
              if (!d || d.type !== "spacekernel:worker-attach") return;
              if (d.attachNonce !== attachNonce || ev.source !== iframe.contentWindow) {
                return;
              }
              window.removeEventListener("message", onMsg);
              ctrlPort = ev.ports[0];
              const rpcCh = new MessageChannel();
              rpcPort = rpcCh.port1;
              rpcPort.onmessage = (rev) => {
                const msg = rev.data;
                if (!msg || typeof msg !== "object") return;
                if (msg.type === "spacekernel:worker-init-error") {
                  console.error("[worker-init-error]", msg.message);
                  reject(new Error("worker init error: " + msg.message));
                  return;
                }
                if (msg.id !== undefined) {
                  if (msg.method === "worker.report") {
                    rpcReport = msg.params;
                    rpcPort.postMessage({ id: msg.id, ok: true, result: { accepted: true } });
                    resolveReport(rpcReport);
                  } else {
                    rpcPort.postMessage({ id: msg.id, ok: true, result: null });
                  }
                }
              };
              rpcPort.start();
              ctrlPort.start();
              ctrlPort.postMessage(
                {
                  type: "spacekernel:worker-start",
                  rpcPort: rpcCh.port2,
                  meta: { workerId },
                  entryPath,
                  entryCode,
                  files,
                },
                [rpcCh.port2],
              );
              resolve({
                iframe,
                ctrlPort,
                rpcPort,
                reportPromise,
                terminate() {
                  const t0 = performance.now();
                  return new Promise((resTerm) => {
                    ctrlPort.onmessage = (cev) => {
                      if (cev.data && cev.data.type === "spacekernel:worker-terminated") {
                        const elapsedMs = performance.now() - t0;
                        try { ctrlPort.close(); } catch (_) {}
                        try { rpcPort.close(); } catch (_) {}
                        iframe.srcdoc = "";
                        iframe.remove();
                        resTerm(elapsedMs);
                      }
                    };
                    ctrlPort.postMessage({ type: "spacekernel:worker-terminate" });
                  });
                },
              });
            };
            window.addEventListener("message", onMsg);
            iframe.srcdoc = srcdoc;
            document.body.appendChild(iframe);
            setTimeout(() => reject(new Error("worker attach timeout")), 5000);
          });
        }

        // 1. Probe worker isolation, multi-file ES module loading, nested-worker block, zero-egress, and MessagePort RPC.
        const w1 = await mountIsolatedWorker(
          probeSrcdoc,
          "pw_attach_nonce_1",
          "wrk_probe_1",
          { entryPath: "worker/main.js", files: probeFiles },
        );
        const report = await w1.reportPromise;
        const w1TermMs = await w1.terminate();

        // 2. Infinite-loop worker MUST be killed in milliseconds via worker.terminate()
        //    while Stage remains 100% responsive.
        const spinWorkerCode = `
          await globalThis.spacekernel.call('worker.report', { spinning: true });
          while (true) {}
        `;
        const w2 = await mountIsolatedWorker(
          spinSrcdoc,
          "pw_attach_nonce_2",
          "wrk_spin_2",
          { entryCode: spinWorkerCode },
        );
        await w2.reportPromise;
        const spinTermMs = await w2.terminate();
        const remainingFrames = document.querySelectorAll("iframe").length;

        return { report, w1TermMs, spinTermMs, remainingFrames };
      },
      { probeSrcdoc, probeFiles, spinSrcdoc },
    );

    assert.equal(result.report.origin, "null", "Web Worker MUST run in opaque origin");
    assert.equal(result.report.importedValue, 42, "Multi-file relative ESM import MUST work");
    assert.equal(result.report.workerBlocked, true);
    assert.equal(result.report.sharedWorkerBlocked, true);
    assert.equal(result.report.importScriptsBlocked, true);
    assert.equal(result.report.fetchBlocked, true);
    assert.equal(result.report.xhrBlocked, true);
    assert.equal(result.report.wsBlocked, true);
    assert.equal(result.report.esBlocked, true);
    assert.equal(result.report.wtBlocked, true);
    assert.equal(result.report.idbBlocked, true);
    assert.equal(result.report.cachesBlocked, true);
    assert.equal(result.report.bcBlocked, true);
    assert.equal(result.report.nestedWorkerThrew, true);
    assert.equal(result.report.egressThrew, true);
    assert.deepEqual(externalProbeRequests, [], "Zero HTTP requests may leave isolated Worker");
    assert.deepEqual(networkOut, [], "Playwright MUST observe zero egress requests");
    assert(
      result.spinTermMs < 500,
      `Infinite-loop worker must be terminated rapidly, got ${result.spinTermMs}ms`,
    );
    assert.equal(result.remainingFrames, 0, "Zero zombie bootstrap iframes may remain");
  } finally {
    await new Promise((r) => stageSrv.server.close(r));
    await new Promise((r) => externalSrv.server.close(r));
  }
});

test("Native loopback Worker HTTP CSP enforces worker-src 'none' and connect-src 'none' in Chromium even without JS stripping", async ({
  page,
}) => {
  const { nativeWorkerCsp } = loadProductionWorkerSandboxPieces();
  const leakedRequests = [];
  const targetSrv = await startTempServer((req, res) => {
    leakedRequests.push(req.url);
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("leaked");
  });

  const childWorkerRequests = [];
  const workerSrv = await startTempServer((req, res) => {
    if (req.url === "/child.js") {
      childWorkerRequests.push(req.url);
      res.writeHead(200, { "Content-Type": "text/javascript" });
      res.end("self.postMessage('escaped');");
      return;
    }
    if (req.url === "/boot") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy":
          "default-src 'none'; script-src 'unsafe-inline'; worker-src 'self'; child-src 'self'; connect-src 'none';",
      });
      res.end(`<!doctype html><html><body><script>
        const w = new Worker('/worker.js', { type: 'module' });
        w.onmessage = (ev) => { window.__nativeCspResult = ev.data; };
      </script></body></html>`);
      return;
    }
    if (req.url === "/worker.js") {
      res.writeHead(200, {
        "Content-Type": "text/javascript; charset=utf-8",
        "Content-Security-Policy": nativeWorkerCsp,
      });
      res.end(`
        let nestedBlocked = false;
        let fetchBlocked = false;
        let wsBlocked = false;
        try {
          nestedBlocked = await new Promise((resolve) => {
            const nw = new Worker('/child.js');
            nw.onerror = () => resolve(true);
            nw.onmessage = () => resolve(false);
            setTimeout(() => resolve(true), 400);
          });
        } catch (_) {
          nestedBlocked = true;
        }
        try {
          await fetch(${JSON.stringify(`${targetSrv.origin}/leak`)});
        } catch (_) {
          fetchBlocked = true;
        }
        try {
          await new Promise((resolve, reject) => {
            const s = new WebSocket(${JSON.stringify(`ws://127.0.0.1:${targetSrv.port}/ws`)});
            s.onopen = () => resolve(true);
            s.onerror = () => reject(new Error('blocked'));
          });
        } catch (_) {
          wsBlocked = true;
        }
        self.postMessage({ nestedBlocked, fetchBlocked, wsBlocked });
      `);
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  try {
    await page.goto(`${workerSrv.origin}/boot`);
    await page.waitForFunction(() => Boolean(window.__nativeCspResult), { timeout: 5000 });
    const res = await page.evaluate(() => window.__nativeCspResult);
    assert.equal(res.nestedBlocked, true, "Chromium MUST enforce worker-src 'none' on Native Worker");
    assert.deepEqual(childWorkerRequests, [], "Zero nested worker scripts may be fetched");
    assert.equal(res.fetchBlocked, true, "Chromium MUST enforce connect-src 'none' on fetch");
    assert.equal(res.wsBlocked, true, "Chromium MUST enforce connect-src 'none' on WebSocket");
    assert.deepEqual(leakedRequests, [], "Zero network packets may reach target server");
  } finally {
    await new Promise((r) => workerSrv.server.close(r));
    await new Promise((r) => targetSrv.server.close(r));
  }
});
