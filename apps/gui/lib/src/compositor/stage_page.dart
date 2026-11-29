import 'dart:convert';

import '../host/trusted_host_gateway.dart';
import 'stage_scene_runtime.dart';

/// Strictly opaque Web child CSP:
/// - `frame-src 'none'` blocks nested iframes & subframe navigations
/// - Deliberately omits `child-src 'none'` so blob DedicatedWorkers are not broken
const String kWebChildSandboxCspMeta =
    '<meta http-equiv="Content-Security-Policy" content="'
    "default-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "script-src 'unsafe-inline' 'wasm-unsafe-eval' blob:; "
    "style-src 'unsafe-inline' blob:; "
    "img-src data: blob:; "
    "font-src data: blob:; "
    "media-src data: blob:; "
    "connect-src 'none'; "
    "frame-src 'none'; "
    "object-src 'none';"
    '" />';

String _escapeHtmlAttr(String value) => value
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');

String _escapeInlineScript(String js) => js.replaceAllMapped(
  RegExp(r'</(script)', caseSensitive: false),
  (m) => '<\\/${m.group(1)!}',
);

/// Builds the minimal trusted compositor Stage HTML/JS document loaded inside the single
/// Native WebView (`http://localhost:<stagePort>/stage/<secret>/index.html`).
///
/// Enforces:
/// - Flat `1 pid = 1 iframe` hierarchy (zero nested child iframes)
/// - `sandbox` & `src` assigned BEFORE DOM insertion + `load` listener in same turn
/// - Unconditional `container_violation` destroy + report on `loadCount >= 2` or
///   `iframe.contentWindow.length > 0`
/// - Hidden surface `inert = true`, `display = none`, and `blur()` enforcement
/// - External `document.activeElement` focus tracking
String buildNativeStageHtml({
  required String scriptNonce,
  required String controlToken,
  required int stagePort,
}) {
  final configJson = jsonEncode(<String, Object?>{
    'wsUrl': 'ws://localhost:$stagePort/_stage/control',
    'token': controlToken,
  });

  final js = '''
(function(cfg) {
  'use strict';
  const stageRoot = document.getElementById('spacekernel-stage-root');
  const frames = new Map(); // surfaceId -> { pid, role, iframe, loadCount }
  const workers = new Map(); // workerId -> { pid, iframe, origin, terminateToken, loadCount }
  let activeSurfaceId = null;
  let currentColorScheme = '';
  let ws = null;
  let reconnectDelay = 100;
  let audioCapture = null; // { pid, stream, audioCtx, source, processor, muteGain, chunks, totalSamples, inputSampleRate, startedAtMs, timer }

  $kStageSceneRuntimeJs
  const scene = createStageSceneRuntime({
    stageRoot: stageRoot,
    onInactiveSurfacePointer: function(sid) {
      const entry = frames.get(sid);
      if (!entry || !scene.isVisible(sid)) return;
      activeSurfaceId = sid;
      send({ type: 'surface_interacted', surfaceId: sid, pid: entry.pid });
    }
  });

  function encodePcm16WavBase64(chunks, totalSamples, inputRate) {
    const targetRate = 16000;
    const merged = new Float32Array(totalSamples);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.length;
    }
    const ratio = inputRate > 0 ? inputRate / targetRate : 1;
    const outLen = Math.max(1, Math.round(merged.length / ratio));
    const down = new Float32Array(outLen);
    if (ratio > 1) {
      for (let i = 0; i < outLen; i++) {
        const start = Math.floor(i * ratio);
        const end = Math.min(merged.length, Math.max(start + 1, Math.floor((i + 1) * ratio)));
        let sum = 0;
        for (let j = start; j < end; j++) sum += merged[j] || 0;
        down[i] = sum / (end - start);
      }
    } else {
      for (let i = 0; i < outLen; i++) {
        const pos = i * ratio;
        const lo = Math.floor(pos);
        const hi = Math.min(merged.length - 1, lo + 1);
        const frac = pos - lo;
        down[i] = (merged[lo] || 0) * (1 - frac) + (merged[hi] || 0) * frac;
      }
    }
    const dataBytes = down.length * 2;
    const buf = new ArrayBuffer(44 + dataBytes);
    const v = new DataView(buf);
    const wsStr = (o, s) => { for (let i = 0; i < s.length; i++) v.setUint8(o + i, s.charCodeAt(i)); };
    wsStr(0, 'RIFF');
    v.setUint32(4, 36 + dataBytes, true);
    wsStr(8, 'WAVE');
    wsStr(12, 'fmt ');
    v.setUint32(16, 16, true);
    v.setUint16(20, 1, true);
    v.setUint16(22, 1, true);
    v.setUint32(24, targetRate, true);
    v.setUint32(28, targetRate * 2, true);
    v.setUint16(32, 2, true);
    v.setUint16(34, 16, true);
    wsStr(36, 'data');
    v.setUint32(40, dataBytes, true);
    let pos = 44;
    for (let i = 0; i < down.length; i++) {
      const s = Math.max(-1, Math.min(1, down[i] || 0));
      v.setInt16(pos, s < 0 ? Math.round(s * 0x8000) : Math.round(s * 0x7fff), true);
      pos += 2;
    }
    const u8 = new Uint8Array(buf);
    let bin = '';
    const step = 0x8000;
    for (let i = 0; i < u8.length; i += step) {
      bin += String.fromCharCode.apply(null, u8.subarray(i, i + step));
    }
    const now = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    const name = 'voice-' + now.getFullYear() + pad(now.getMonth() + 1) + pad(now.getDate()) + '-' + pad(now.getHours()) + pad(now.getMinutes()) + pad(now.getSeconds()) + '.wav';
    return {
      name: name,
      mime: 'audio/wav',
      sampleRate: targetRate,
      durationMs: Math.max(100, Math.round((down.length / targetRate) * 1000)),
      bytesBase64: btoa(bin)
    };
  }

  function teardownAudioCapture() {
    const cap = audioCapture;
    audioCapture = null;
    if (!cap) return null;
    try { if (cap.timer) clearInterval(cap.timer); } catch (_) {}
    try { if (cap.processor) { cap.processor.onaudioprocess = null; cap.processor.disconnect(); } } catch (_) {}
    try { if (cap.source) cap.source.disconnect(); } catch (_) {}
    try { if (cap.muteGain) cap.muteGain.disconnect(); } catch (_) {}
    try { if (cap.audioCtx) cap.audioCtx.close(); } catch (_) {}
    try { if (cap.stream) cap.stream.getTracks().forEach((t) => t.stop()); } catch (_) {}
    return cap;
  }

  async function handleStartAudioCapture(msg) {
    const reqId = String(msg.reqId || '');
    const pid = Number(msg.pid || 0);
    teardownAudioCapture();
    try {
      if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
        throw new Error('Microphone capture is unavailable');
      }
      const AudioCtxCtor = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtxCtor) throw new Error('Web Audio API is unavailable');
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true, autoGainControl: true }
      });
      const audioCtx = new AudioCtxCtor();
      if (audioCtx.state === 'suspended') {
        try { await audioCtx.resume(); } catch (_) {}
      }
      const source = audioCtx.createMediaStreamSource(stream);
      const processor = audioCtx.createScriptProcessor(4096, 1, 1);
      const muteGain = audioCtx.createGain();
      muteGain.gain.value = 0;
      const cap = {
        pid: pid,
        stream: stream,
        audioCtx: audioCtx,
        source: source,
        processor: processor,
        muteGain: muteGain,
        chunks: [],
        totalSamples: 0,
        inputSampleRate: audioCtx.sampleRate || 48000,
        startedAtMs: Date.now(),
        lastLevel: 0.18,
        timer: null
      };
      processor.onaudioprocess = function(ev) {
        if (audioCapture !== cap) return;
        const input = ev.inputBuffer.getChannelData(0);
        if (!input || input.length === 0) return;
        const copy = new Float32Array(input.length);
        copy.set(input);
        cap.chunks.push(copy);
        cap.totalSamples += copy.length;
        let sumSq = 0;
        for (let i = 0; i < copy.length; i++) sumSq += copy[i] * copy[i];
        const rms = Math.sqrt(sumSq / copy.length);
        cap.lastLevel = Math.max(0.16, Math.min(1, 0.16 + Math.pow(Math.min(1, rms * 5.2), 0.72) * 0.84));
      };
      source.connect(processor);
      processor.connect(muteGain);
      muteGain.connect(audioCtx.destination);
      cap.timer = setInterval(function() {
        if (audioCapture !== cap) return;
        send({
          type: 'media_capture_level',
          pid: cap.pid,
          elapsedMs: Date.now() - cap.startedAtMs,
          level: cap.lastLevel
        });
      }, 100);
      audioCapture = cap;
      send({ type: 'media_capture_reply', reqId: reqId, ok: true, result: { sampleRate: 16000 } });
    } catch (err) {
      teardownAudioCapture();
      send({ type: 'media_capture_reply', reqId: reqId, ok: false, error: String(err && err.message ? err.message : err) });
    }
  }

  function handleStopAudioCapture(msg) {
    const reqId = String(msg.reqId || '');
    const pid = Number(msg.pid || 0);
    if (!audioCapture || (pid > 0 && audioCapture.pid !== pid)) {
      send({ type: 'media_capture_reply', reqId: reqId, ok: true, result: null });
      return;
    }
    const cap = teardownAudioCapture();
    if (!cap || cap.totalSamples === 0) {
      send({ type: 'media_capture_reply', reqId: reqId, ok: true, result: null });
      return;
    }
    const result = encodePcm16WavBase64(cap.chunks, cap.totalSamples, cap.inputSampleRate);
    send({ type: 'media_capture_reply', reqId: reqId, ok: true, result: result });
  }

  function handleCancelAudioCapture(msg) {
    const pid = Number(msg.pid || 0);
    if (audioCapture && (pid <= 0 || audioCapture.pid === pid)) {
      teardownAudioCapture();
    }
  }

  function send(msg) {
    if (ws && ws.readyState === 1) {
      try { ws.send(JSON.stringify(msg)); } catch (_) {}
    }
  }

  function destroySurface(surfaceId, violationReason) {
    const entry = frames.get(surfaceId);
    if (!entry) return;
    frames.delete(surfaceId);
    scene.unregisterSurface(surfaceId);
    try {
      entry.iframe.inert = true;
      entry.iframe.src = 'about:blank';
      entry.iframe.remove();
    } catch (_) {}
    if (activeSurfaceId === surfaceId) {
      activeSurfaceId = null;
    }
    if (violationReason) {
      send({
        type: 'container_violation',
        surfaceId: surfaceId,
        pid: entry.pid,
        reason: violationReason
      });
    }
  }

  function mountSurface(msg) {
    const surfaceId = String(msg.surfaceId || '');
    const pid = Number(msg.pid || 0);
    const url = String(msg.launchUrl || '');
    const role = String(msg.role || 'window');
    if (!surfaceId || !url) return;
    if (frames.has(surfaceId)) {
      destroySurface(surfaceId, null);
    }

    const iframe = document.createElement('iframe');
    iframe.className = 'ns-stage-frame';
    iframe.dataset.surfaceId = surfaceId;
    iframe.dataset.pid = String(pid);
    iframe.dataset.role = role;
    // Set sandbox & src BEFORE DOM append, and attach load listener in same turn.
    iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin');
    iframe.setAttribute('referrerpolicy', 'no-referrer');
    iframe.setAttribute('allow', "microphone 'none'");
    iframe.style.position = 'fixed';
    iframe.style.border = '0';
    iframe.style.margin = '0';
    iframe.style.padding = '0';
    iframe.style.background = 'transparent';
    const scheme = typeof msg.colorScheme === 'string' && msg.colorScheme
      ? msg.colorScheme
      : currentColorScheme;
    if (scheme) {
      currentColorScheme = scheme;
      document.documentElement.style.colorScheme = scheme;
      iframe.style.colorScheme = scheme;
    }
    if (role === 'wm') {
      iframe.style.left = '0px';
      iframe.style.top = '0px';
      iframe.style.width = '100vw';
      iframe.style.height = '100vh';
      iframe.style.zIndex = '1';
      iframe.style.display = 'block';
      iframe.inert = false;
    } else {
      iframe.style.left = '0px';
      iframe.style.top = '0px';
      iframe.style.width = '0px';
      iframe.style.height = '0px';
      iframe.style.zIndex = '10';
      iframe.style.display = 'none';
      iframe.inert = true;
    }

    const entry = {
      pid: pid,
      role: role,
      iframe: iframe,
      loadCount: 0
    };
    frames.set(surfaceId, entry);
    scene.registerSurface(surfaceId, iframe, role);

    iframe.addEventListener('load', function() {
      const cur = frames.get(surfaceId);
      if (!cur || cur.iframe !== iframe) return;
      cur.loadCount += 1;
      let nestedFrames = 0;
      try {
        nestedFrames = iframe.contentWindow ? iframe.contentWindow.length : 0;
      } catch (_) {
        nestedFrames = 0;
      }
      if (cur.loadCount >= 2) {
        destroySurface(surfaceId, 'unexpected_reload_or_navigation');
        return;
      }
      if (nestedFrames > 0) {
        destroySurface(surfaceId, 'nested_subframe_detected');
        return;
      }
      send({ type: 'surface_loaded', surfaceId: surfaceId, pid: pid });
    });

    iframe.src = url;
    stageRoot.appendChild(iframe);
  }

  function destroyWorker(workerId, violationReason) {
    const entry = workers.get(workerId);
    if (!entry) return;
    workers.delete(workerId);
    try {
      if (entry.iframe.contentWindow && entry.terminateToken && entry.origin) {
        entry.iframe.contentWindow.postMessage(
          { type: 'spacekernel:worker-terminate', token: entry.terminateToken },
          entry.origin
        );
      }
    } catch (_) {}
    try {
      entry.iframe.inert = true;
      entry.iframe.src = 'about:blank';
      entry.iframe.remove();
    } catch (_) {}
    if (violationReason) {
      send({
        type: 'container_violation',
        surfaceId: workerId,
        pid: entry.pid,
        reason: violationReason
      });
    }
  }

  function mountWorker(msg) {
    const workerId = String(msg.workerId || '');
    const pid = Number(msg.pid || 0);
    const url = String(msg.launchUrl || '');
    const origin = String(msg.origin || '');
    const terminateToken = String(msg.terminateToken || '');
    if (!workerId || !url || !origin) return;
    if (workers.has(workerId)) {
      destroyWorker(workerId, null);
    }

    const iframe = document.createElement('iframe');
    iframe.className = 'ns-worker-frame';
    iframe.dataset.workerId = workerId;
    iframe.dataset.pid = String(pid);
    iframe.dataset.role = 'worker';
    iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin');
    iframe.setAttribute('referrerpolicy', 'no-referrer');
    iframe.setAttribute('allow', "microphone 'none'");
    iframe.style.position = 'fixed';
    iframe.style.left = '0px';
    iframe.style.top = '0px';
    iframe.style.width = '0px';
    iframe.style.height = '0px';
    iframe.style.border = '0';
    iframe.style.display = 'none';
    iframe.inert = true;

    const entry = {
      pid: pid,
      iframe: iframe,
      origin: origin,
      terminateToken: terminateToken,
      loadCount: 0
    };
    workers.set(workerId, entry);

    iframe.addEventListener('load', function() {
      const cur = workers.get(workerId);
      if (!cur || cur.iframe !== iframe) return;
      cur.loadCount += 1;
      let nestedFrames = 0;
      try {
        nestedFrames = iframe.contentWindow ? iframe.contentWindow.length : 0;
      } catch (_) {
        nestedFrames = 0;
      }
      if (cur.loadCount >= 2) {
        destroyWorker(workerId, 'unexpected_reload_or_navigation');
        return;
      }
      if (nestedFrames > 0) {
        destroyWorker(workerId, 'nested_subframe_detected');
        return;
      }
      send({ type: 'worker_loaded', workerId: workerId, pid: pid });
    });

    iframe.src = url;
    stageRoot.appendChild(iframe);
  }

  function applyFrame(msg) {
    scene.applyFrame(msg);

    if (typeof msg.focusTarget === 'string' && msg.focusTarget.length > 0) {
      focusSurface(msg.focusTarget);
    }
  }

  function focusSurface(target) {
    if (target === 'host') {
      if (document.activeElement && typeof document.activeElement.blur === 'function') {
        try { document.activeElement.blur(); } catch (_) {}
      }
      activeSurfaceId = null;
      return;
    }
    const entry = frames.get(target);
    if (!entry || !scene.isVisible(target) || entry.iframe.inert) return;
    activeSurfaceId = target;
    try {
      if (entry.iframe.contentWindow) {
        entry.iframe.contentWindow.focus();
      } else {
        entry.iframe.focus();
      }
    } catch (_) {}
  }

  // External focus detection when user clicks directly into a child iframe
  // (including direct iframe-to-iframe focus switches where window.blur does not re-fire).
  function observeFocusedIframe() {
    const active = document.activeElement;
    if (!active || active.tagName !== 'IFRAME') return;
    const sid = active.dataset ? active.dataset.surfaceId : null;
    if (!sid || sid === activeSurfaceId) return;
    const entry = frames.get(sid);
    if (!entry || !scene.isVisible(sid) || entry.iframe.inert) {
      try { active.blur(); } catch (_) {}
      return;
    }
    activeSurfaceId = sid;
    send({ type: 'surface_interacted', surfaceId: sid, pid: entry.pid });
  }

  window.addEventListener('blur', function() {
    setTimeout(observeFocusedIframe, 0);
  });

  function emitViewport() {
    send({
      type: 'viewport_changed',
      width: window.innerWidth,
      height: window.innerHeight
    });
  }
  window.addEventListener('resize', emitViewport);

  // Periodic nested-iframe sweep + iframe-to-iframe activeElement sync.
  setInterval(function() {
    observeFocusedIframe();
    for (const [sid, entry] of Array.from(frames.entries())) {
      try {
        if (entry.iframe.contentWindow && entry.iframe.contentWindow.length > 0) {
          destroySurface(sid, 'nested_subframe_detected');
        }
      } catch (_) {}
    }
  }, 150);

  function connect() {
    try {
      ws = new WebSocket(cfg.wsUrl);
    } catch (_) {
      setTimeout(connect, reconnectDelay);
      return;
    }
    ws.onopen = function() {
      reconnectDelay = 100;
      send({ type: 'auth', token: cfg.token });
      emitViewport();
    };
    ws.onmessage = function(ev) {
      if (typeof ev.data !== 'string') return;
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (!msg || typeof msg !== 'object') return;
      switch (msg.type) {
        case 'mount_surface':
          mountSurface(msg);
          break;
        case 'unmount_surface':
          destroySurface(String(msg.surfaceId || ''), null);
          break;
        case 'mount_worker':
          mountWorker(msg);
          break;
        case 'unmount_worker':
          destroyWorker(String(msg.workerId || ''), null);
          break;
        case 'apply_frame':
          applyFrame(msg);
          break;
        case 'focus_surface':
          focusSurface(String(msg.target || ''));
          break;
        case 'update_color_scheme': {
          const scheme = msg.isDark ? 'dark' : 'light';
          currentColorScheme = scheme;
          document.documentElement.style.colorScheme = scheme;
          for (const entry of frames.values()) {
            entry.iframe.style.colorScheme = scheme;
          }
          break;
        }
        case 'start_audio_capture':
          handleStartAudioCapture(msg);
          break;
        case 'stop_audio_capture':
          handleStopAudioCapture(msg);
          break;
        case 'cancel_audio_capture':
          handleCancelAudioCapture(msg);
          break;
      }
    };
    ws.onclose = function() {
      ws = null;
      const delay = reconnectDelay;
      reconnectDelay = Math.min(1000, reconnectDelay * 2);
      setTimeout(connect, delay);
    };
  }
  connect();
})($configJson);
''';

  return '<!doctype html><html><head>'
      '<meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<style>html,body,#spacekernel-stage-root{margin:0;padding:0;width:100%;height:100%;overflow:hidden;background:transparent;}</style>'
      '</head><body>'
      '<div id="spacekernel-stage-root"></div>'
      '<script nonce="${_escapeHtmlAttr(scriptNonce)}">${_escapeInlineScript(js)}</script>'
      '</body></html>';
}

int? _findTagCloseIndex(String html, int tagStart) {
  String? quote;
  for (var i = tagStart + 1; i < html.length; i++) {
    final ch = html[i];
    if (quote != null) {
      // Fail closed on angle brackets inside quoted attributes so host scanning
      // can never diverge from HTML5 tokenization.
      if (ch == '>' || ch == '<') return null;
      if (ch == quote) quote = null;
      continue;
    }
    if (ch == '"' || ch == "'") {
      quote = ch;
    } else if (ch == '<') {
      return null;
    } else if (ch == '>') {
      return i;
    }
  }
  return null;
}

bool _isAsciiWs(int unit) =>
    unit == 0x20 || unit == 0x09 || unit == 0x0A || unit == 0x0D || unit == 0x0C;

int? _findSafeHeadInsertionOffset(String html) {
  final len = html.length;
  var pos = 0;
  var seenDoctype = false;
  var seenHtml = false;
  while (pos < len) {
    while (pos < len && _isAsciiWs(html.codeUnitAt(pos))) {
      pos++;
    }
    if (pos >= len || html.codeUnitAt(pos) != 0x3C) return null;
    // Never skip HTML comments before <head>: abruptly closed comments (<!-->, <!--->)
    // create an HTML5 parser differential that can force injected <meta CSP> into <body>.
    if (html.startsWith('<!--', pos)) {
      return null;
    }
    if (!seenDoctype && !seenHtml) {
      // Match only canonical attribute-free HTML5 DOCTYPE (rejects bogus DOCTYPE differentials).
      final doctypeMatch =
          RegExp(r'<!doctype\s+html\s*>', caseSensitive: false)
              .matchAsPrefix(html, pos);
      if (doctypeMatch != null) {
        seenDoctype = true;
        pos = doctypeMatch.end;
        continue;
      }
      if (RegExp(r'<!doctype\b', caseSensitive: false).matchAsPrefix(html, pos) !=
          null) {
        return null;
      }
    }
    if (!seenHtml) {
      if (RegExp(r'<html(?=\s|>|/)', caseSensitive: false).matchAsPrefix(html, pos) !=
          null) {
        final closeIdx = _findTagCloseIndex(html, pos);
        if (closeIdx == null || html.codeUnitAt(closeIdx - 1) == 0x2F) return null;
        seenHtml = true;
        pos = closeIdx + 1;
        continue;
      }
    }
    if (RegExp(r'<head(?=\s|>|/)', caseSensitive: false).matchAsPrefix(html, pos) !=
        null) {
      final closeIdx = _findTagCloseIndex(html, pos);
      if (closeIdx == null || html.codeUnitAt(closeIdx - 1) == 0x2F) return null;
      return closeIdx + 1;
    }
    return null;
  }
  return null;
}

String _normalizeEntryRel(String? entryPath) {
  final raw = (entryPath == null || entryPath.isEmpty ? 'index.html' : entryPath)
      .replaceFirst(RegExp(r'^/+'), '');
  return raw.startsWith('app/') ? raw.substring(4) : raw;
}

String _dirOfRel(String relPath) {
  final idx = relPath.lastIndexOf('/');
  return idx == -1 ? '' : relPath.substring(0, idx);
}

String? _resolveInBundle(
  String baseDir,
  String rawRef,
  Map<String, ({String mime, String base64})> bundleMap,
) {
  final clean = rawRef.split('#').first.split('?').first.trim();
  if (clean.isEmpty ||
      RegExp(r'^(?:data:|blob:|https?:|//|#)', caseSensitive: false).hasMatch(clean)) {
    return null;
  }
  final combined = clean.startsWith('/')
      ? clean.substring(1)
      : (baseDir.isEmpty ? clean : '$baseDir/$clean');
  final stack = <String>[];
  for (final seg in combined.split('/')) {
    if (seg.isEmpty || seg == '.') continue;
    if (seg == '..') {
      if (stack.isEmpty) return null;
      stack.removeLast();
    } else {
      stack.add(seg);
    }
  }
  final normalized = stack.join('/');
  return bundleMap.containsKey(normalized) ? normalized : null;
}

/// Assembles a self-contained opaque-origin `srcdoc` HTML payload for Web flat Stage iframes.
///
/// Uses synchronous upward single-`MessageChannel` attachment via `__SPACEKERNEL_STAGE_ATTACH_NONCE__`
/// and removes its bootstrap `<script>` element immediately after posting. Never uses `document.write()`.
String assembleFlatWebSrcdocHtml({
  required String rawHtml,
  required String tokensCss,
  required String sdkJs,
  required String stageAttachNonce,
  String? uiKitCss,
  String? entryPath,
  List<HostAppBundleFile> appFiles = const [],
  String? loaderJs,
}) {
  final entryRel = _normalizeEntryRel(entryPath);
  final entryDir = _dirOfRel(entryRel);
  final bundleMap = <String, ({String mime, String base64})>{};
  var nonEntryCount = 0;
  for (final f in appFiles) {
    bundleMap[f.path] = (mime: f.mime, base64: base64Encode(f.bytes));
    if (f.path != entryRel) nonEntryCount++;
  }

  var html = rawHtml;
  if (nonEntryCount > 0 && loaderJs != null && loaderJs.isNotEmpty) {
    const tagAttrsPattern = r'''((?:[^>"']|"[^"]*"|'[^']*')*)''';
    final hrefAttrRe = RegExp(
      r'''\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')''',
      caseSensitive: false,
    );
    final srcAttrRe = RegExp(
      r'''\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)')''',
      caseSensitive: false,
    );
    html = html.replaceAllMapped(
      RegExp('<link\\b$tagAttrsPattern>', caseSensitive: false),
      (m) {
        final full = m.group(0)!;
        final attrs = m.group(1)!;
        if (RegExp(
          r'''\brel\s*=\s*(?:"(?:modulepreload|preload)"|'(?:modulepreload|preload)')''',
          caseSensitive: false,
        ).hasMatch(attrs)) {
          return '';
        }
        if (!RegExp(
          r'''\brel\s*=\s*(?:"stylesheet"|'stylesheet')''',
          caseSensitive: false,
        ).hasMatch(attrs)) {
          return full;
        }
        final hrefMatch = hrefAttrRe.firstMatch(attrs);
        if (hrefMatch == null) return full;
        final rawHref = hrefMatch.group(1) ?? hrefMatch.group(2) ?? '';
        final resolved = _resolveInBundle(entryDir, rawHref, bundleMap);
        if (resolved == null) return full;
        final nextAttrs = attrs
            .replaceAll(
              RegExp(
                r'''\s*\bcrossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'))?''',
                caseSensitive: false,
              ),
              '',
            )
            .replaceFirst(hrefAttrRe, 'data-ns-href="${_escapeHtmlAttr(resolved)}"');
        return '<link$nextAttrs>';
      },
    );
    html = html.replaceAllMapped(
      RegExp('<script\\b$tagAttrsPattern>([\\s\\S]*?)</script>', caseSensitive: false),
      (m) {
        final full = m.group(0)!;
        final attrs = m.group(1)!;
        final body = m.group(2)!;
        if (!RegExp(
          r'''\btype\s*=\s*(?:"module"|'module')''',
          caseSensitive: false,
        ).hasMatch(attrs)) {
          return full;
        }
        final srcMatch = srcAttrRe.firstMatch(attrs);
        if (srcMatch != null) {
          final rawSrc = srcMatch.group(1) ?? srcMatch.group(2) ?? '';
          final resolved = _resolveInBundle(entryDir, rawSrc, bundleMap);
          if (resolved == null) return full;
          final nextAttrs = attrs
              .replaceAll(
                RegExp(
                  r'''\s*\bcrossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'))?''',
                  caseSensitive: false,
                ),
                '',
              )
              .replaceFirst(
                RegExp(r'''\btype\s*=\s*(?:"module"|'module')''', caseSensitive: false),
                'type="application/x-spacekernel-module"',
              )
              .replaceFirst(srcAttrRe, 'data-ns-src="${_escapeHtmlAttr(resolved)}"');
          return '<script$nextAttrs></script>';
        }
        final nextAttrs = attrs.replaceFirst(
          RegExp(r'''\btype\s*=\s*(?:"module"|'module')''', caseSensitive: false),
          'type="application/x-spacekernel-module"',
        );
        return '<script$nextAttrs>$body</script>';
      },
    );
    html = html.replaceAllMapped(
      RegExp('<img\\b$tagAttrsPattern>', caseSensitive: false),
      (m) {
        final full = m.group(0)!;
        final attrs = m.group(1)!;
        final srcMatch = srcAttrRe.firstMatch(attrs);
        if (srcMatch == null) return full;
        final rawSrc = srcMatch.group(1) ?? srcMatch.group(2) ?? '';
        final resolved = _resolveInBundle(entryDir, rawSrc, bundleMap);
        if (resolved == null) return full;
        final nextAttrs = attrs.replaceFirst(
          srcAttrRe,
          'data-ns-src="${_escapeHtmlAttr(resolved)}"',
        );
        return '<img$nextAttrs>';
      },
    );
  }

  final tokensStyle = '<style id="spacekernel-tokens">\n$tokensCss\n</style>';
  final kitStyle = (uiKitCss != null && uiKitCss.isNotEmpty)
      ? '<style id="spacekernel-ui-kit">\n$uiKitCss\n</style>'
      : '';
  final wrappedSdkJs =
      '(function(__SPACEKERNEL_STAGE_ATTACH_NONCE__){\n'
      'try{if(document.currentScript)document.currentScript.remove();}catch(_){}\n'
      '$sdkJs\n'
      '})(${jsonEncode(stageAttachNonce)});';
  final sdkScript = '<script>\n${_escapeInlineScript(wrappedSdkJs)}\n</script>';
  final injected = '$kWebChildSandboxCspMeta$kitStyle$tokensStyle$sdkScript';
  final headInsertOffset = _findSafeHeadInsertionOffset(html);
  if (headInsertOffset != null) {
    html = html.replaceRange(headInsertOffset, headInsertOffset, injected);
  } else {
    html = '<!doctype html><html><head>$injected</head><body>$html</body></html>';
  }

  if (nonEntryCount > 0 && loaderJs != null && loaderJs.isNotEmpty) {
    final safeBundleJson = jsonEncode(<String, Object?>{
      'entryDir': entryDir,
      'files': <String, Object?>{
        for (final entry in bundleMap.entries)
          entry.key: <String, String>{
            'mime': entry.value.mime,
            'base64': entry.value.base64,
          },
      },
    }).replaceAll('<', r'\u003c');
    final loaderBlock =
        '<script id="spacekernel-app-bundle" type="application/json">$safeBundleJson</script>'
        '<script>\n${_escapeInlineScript(loaderJs)}\n</script>';
    final bodyClose = RegExp(r'</body>', caseSensitive: false).firstMatch(html);
    if (bodyClose != null) {
      html = html.replaceRange(bodyClose.start, bodyClose.start, loaderBlock);
    } else {
      html = '$html$loaderBlock';
    }
  }
  return html;
}
