(function () {
  if (globalThis.noosalt) return;
  let hostPort = null;
  let sessionMeta = {};
  let nextId = 1;
  const pending = new Map();
  const envListeners = new Set();
  const spaceChangeListeners = new Set();
  const openTargetListeners = new Set();
  const packagesChangeListeners = new Set();
  let readyResolve;
  const readyPromise = new Promise((resolve) => {
    readyResolve = resolve;
  });

  function isSafeTokenKey(key) {
    return typeof key === "string" && /^--ns-[a-z0-9-]+$/.test(key);
  }

  function isSafeTokenValue(val) {
    return typeof val === "string" && val.length > 0 && !/[;{}<>]/.test(val);
  }

  function tokensToCss(tokens, env) {
    const lines = [];
    const isDark = env && typeof env.isDark === "boolean" ? env.isDark : false;
    lines.push(`color-scheme: ${isDark ? "dark" : "light"};`);
    if (tokens && typeof tokens === "object") {
      for (const key of Object.keys(tokens)) {
        const val = tokens[key];
        if (isSafeTokenKey(key) && isSafeTokenValue(val)) {
          lines.push(`${key}: ${val};`);
        }
      }
    }
    return `:root {\n  ${lines.join("\n  ")}\n}`;
  }

  function applyDesignTokens(tokens, env) {
    const root = document.documentElement;
    const e = env || sessionMeta.env || {};
    if (typeof e.isDark === "boolean") {
      root.dataset.nsTheme = e.isDark ? "dark" : "light";
      root.dataset.theme = e.isDark ? "dark" : "light";
    }
    if (typeof e.locale === "string" && e.locale) {
      root.dataset.nsLocale = e.locale;
      root.lang = e.locale.startsWith("zh") ? "zh-CN" : "en";
    }
    if (typeof e.pointer === "string" && e.pointer) {
      root.dataset.nsPointer = e.pointer;
    }

    const css = tokensToCss(tokens, e);
    let styleEl = document.getElementById("noosalt-tokens");
    if (!styleEl) {
      styleEl = document.createElement("style");
      styleEl.id = "noosalt-tokens";
      (document.head || root).appendChild(styleEl);
    }
    styleEl.textContent = css;
  }

  function currentEnvCopy() {
    return Object.assign({}, sessionMeta.env || {});
  }

  function notifyEnvListeners() {
    const metaCopy = { ...sessionMeta, env: currentEnvCopy() };
    for (const fn of envListeners) {
      try {
        fn(metaCopy);
      } catch (_) {}
    }
  }

  function notifySet(listeners, payload) {
    for (const fn of listeners) {
      try {
        fn(payload);
      } catch (_) {}
    }
  }

  function attachPort(port, meta) {
    hostPort = port;
    sessionMeta = Object.assign({ abiVersion: 1 }, meta || {});
    applyDesignTokens(sessionMeta.tokens, sessionMeta.env);
    port.onmessage = (ev) => {
      const msg = ev.data;
      if (!msg) return;
      if (msg.event === "host-update") {
        const nextMeta = msg.meta || {};
        if (nextMeta.env) {
          sessionMeta.env = Object.assign({}, sessionMeta.env || {}, nextMeta.env);
        }
        if (nextMeta.tokens) {
          sessionMeta.tokens = Object.assign({}, sessionMeta.tokens || {}, nextMeta.tokens);
        }
        if (Array.isArray(nextMeta.mounts)) {
          sessionMeta.mounts = nextMeta.mounts;
        }
        applyDesignTokens(sessionMeta.tokens, sessionMeta.env);
        notifyEnvListeners();
        return;
      }
      if (msg.event === "space-changed") {
        notifySet(spaceChangeListeners, msg);
        return;
      }
      if (msg.event === "open-target") {
        sessionMeta.launchTarget = msg.target || null;
        if (msg.target) notifySet(openTargetListeners, msg.target);
        return;
      }
      if (msg.event === "packages-changed") {
        notifySet(packagesChangeListeners, msg);
        return;
      }
      if (typeof msg.id !== "number") return;
      const waiter = pending.get(msg.id);
      if (!waiter) return;
      pending.delete(msg.id);
      if (msg.ok) waiter.resolve(msg.result);
      else waiter.reject(new Error(msg.error || "rpc error"));
    };
    if (typeof port.start === "function") port.start();
    readyResolve(sessionMeta);
    notifyEnvListeners();
    if (sessionMeta.launchTarget) {
      notifySet(openTargetListeners, sessionMeta.launchTarget);
    }
  }

  window.addEventListener("message", (ev) => {
    const data = ev.data || {};
    if (
      (data.type === "noosalt:init" || data.type === "noosalt:desktop-init") &&
      ev.ports &&
      ev.ports[0]
    ) {
      attachPort(ev.ports[0], data.meta || {});
    }
  });

  async function call(method, params, extra) {
    await readyPromise;
    return new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      const payload = Object.assign({ id, method, params: params || {} }, extra || {});
      hostPort.postMessage(payload);
    });
  }

  globalThis.noosalt = {
    abiVersion: 1,
    ready: () => readyPromise,
    info: () => ({ ...sessionMeta }),
    env: currentEnvCopy,
    tokens: () => Object.assign({}, sessionMeta.tokens || {}),
    capabilities: () =>
      Array.isArray(sessionMeta.capabilities) ? sessionMeta.capabilities.slice() : [],
    tokensToCss,
    onEnvChange: (fn) => {
      if (typeof fn !== "function") return () => {};
      envListeners.add(fn);
      if (hostPort) {
        try {
          fn({ ...sessionMeta, env: currentEnvCopy() });
        } catch (_) {}
      }
      return () => envListeners.delete(fn);
    },
    onHostUpdate: (fn) => globalThis.noosalt.onEnvChange(fn),
    onSpaceChange: (fn) => {
      if (typeof fn !== "function") return () => {};
      spaceChangeListeners.add(fn);
      return () => spaceChangeListeners.delete(fn);
    },
    onOpenTarget: (fn) => {
      if (typeof fn !== "function") return () => {};
      openTargetListeners.add(fn);
      if (hostPort && sessionMeta.launchTarget) {
        try {
          fn(sessionMeta.launchTarget);
        } catch (_) {}
      }
      return () => openTargetListeners.delete(fn);
    },
    onPackagesChange: (fn) => {
      if (typeof fn !== "function") return () => {};
      packagesChangeListeners.add(fn);
      return () => packagesChangeListeners.delete(fn);
    },
    vfs: {
      stat: (path) => call("vfs.stat", { path }),
      readdir: (path) => call("vfs.readdir", { path }),
      readText: async (path) => {
        const res = await call("vfs.read", { path, encoding: "utf8" });
        return res.text;
      },
      readBytes: async (path) => {
        const res = await call("vfs.read", { path, encoding: "base64" });
        return res.base64;
      },
      writeText: (path, text) => call("vfs.write", { path, text }),
      writeBytes: (path, base64) => call("vfs.write", { path, base64 }),
      mkdir: (path) => call("vfs.mkdir", { path }),
      remove: (path) => call("vfs.remove", { path }),
      rename: (from, to) => call("vfs.rename", { from, to }),
      mounts: () => call("vfs.mounts", {}),
      history: (path) => call("vfs.history", { path }),
    },
    crdt: {
      open: (path) => call("crdt.open", { path }),
      edit: (path, edit) => call("crdt.edit", { path, edit }),
      shallowSnapshot: (path, destPath) =>
        call("crdt.shallowSnapshot", { path, destPath }),
    },
    sys: {
      open: (path, opts) => call("sys.open", Object.assign({ path }, opts || {})),
      saveAs: (suggestedName, content, opts) => {
        const params = { suggestedName: suggestedName || "untitled.txt" };
        if (typeof content === "string") {
          params.text = content;
        } else if (content && typeof content === "object") {
          Object.assign(params, content);
        }
        if (opts && typeof opts === "object") {
          Object.assign(params, opts);
        }
        return call("sys.saveAs", params);
      },
      requestMount: (mountPointOrOpts, spaceSubpath, writable, appName) => {
        const params =
          mountPointOrOpts && typeof mountPointOrOpts === "object"
            ? mountPointOrOpts
            : {
                mountPoint: mountPointOrOpts,
                spaceSubpath,
                writable: !!writable,
                appName,
              };
        return call("sys.requestMount", params);
      },
      pickFiles: () => call("sys.pickFiles", {}),
      launchTarget: () => sessionMeta.launchTarget || null,
    },
    pkg: {
      listInstalled: () => call("pkg.listInstalled", {}),
      listCatalog: () => call("pkg.listCatalog", {}),
      inspect: (appId) => call("pkg.inspect", { appId }),
      install: (appId) => call("pkg.install", { appId }),
      update: (appId) => call("pkg.update", { appId }),
      uninstall: (appId) => call("pkg.uninstall", { appId }),
    },
    prefs: {
      listOpenWith: () => call("prefs.listOpenWith", {}),
      clearOpenWith: (scope, matchKind, key) =>
        call("prefs.clearOpenWith", { scope, matchKind, key }),
    },
    proc: {
      spawn: (appId, opts) => call("proc.spawn", Object.assign({ appId }, opts || {})),
      list: () => call("proc.list", {}),
      kill: (pid) => call("proc.kill", { pid }),
      proxy: (targetPid, method, params) =>
        call(method, params, { proxyPid: targetPid }),
    },
    shell: {
      exec: (cwd, command) => call("shell.exec", { cwd, command }),
    },
  };
})();
