import { HostClientError, type HostVersionManifest } from "../transport/types.ts";

export interface WebShellVfsBridge {
  stat(path: string): Promise<Record<string, unknown>>;
  readdir(path: string): Promise<Array<Record<string, unknown>>>;
  read(path: string): Promise<Uint8Array>;
  write(path: string, bytes: Uint8Array): Promise<void>;
  writeWithPolicy(path: string, bytes: Uint8Array, policy: string): Promise<void>;
  mkdir(path: string): Promise<void>;
  mkdirWithPolicy(path: string, policy: string): Promise<void>;
  remove(path: string): Promise<void>;
  rename(from: string, to: string): Promise<void>;
}

interface ShellWasmSession {
  exec(cwd: string | undefined, command: string, readOnly: boolean): Promise<{
    stdout?: string;
    stderr?: string;
    exitCode?: number;
    cwd?: string;
  }>;
  invalidate(): void;
  free(): void;
}

interface TerminalWasmSession {
  send(input: Uint8Array): void;
  runUntilIdle(): Promise<{
    status?: string;
    exitCode?: number | null;
    output?: Uint8Array | number[];
  }>;
  resize(rows: number, cols: number): void;
  takeTranscript(): Array<{
    command?: string;
    output?: string;
    outputTruncated?: boolean;
    exitCode?: number;
  }>;
  invalidate(): void;
  free(): void;
}

interface SpaceShellWasmModule {
  default: (wasmPath?: string) => Promise<unknown>;
  WebShellSession: new (vfs: unknown) => ShellWasmSession;
  WebTerminalSession: new (
    vfs: unknown,
    initialCwd: string | undefined,
    rows: number,
    cols: number,
  ) => TerminalWasmSession;
}

interface PtyEntry {
  pid: number;
  term: TerminalWasmSession;
}

function normalizePath(raw: string): string {
  const parts: string[] = [];
  for (const seg of raw.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      parts.pop();
    } else {
      parts.push(seg);
    }
  }
  return parts.length === 0 ? "/" : `/${parts.join("/")}`;
}

function wrapScopedVfs(base: WebShellVfsBridge, allowedRoots: string[]): WebShellVfsBridge {
  const roots = allowedRoots.map(normalizePath);
  for (const root of roots) {
    if (root === "/") {
      throw new HostClientError("PermissionDenied", "allowedRoots cannot include '/'");
    }
  }
  const isAllowed = (p: string) => {
    const norm = normalizePath(p);
    return roots.some((r) => norm === r || norm.startsWith(`${r}/`));
  };
  const isAncestor = (p: string) => {
    const norm = normalizePath(p);
    if (norm === "/") return true;
    return roots.some((r) => r.startsWith(`${norm}/`));
  };
  const ensureAllowed = (p: string) => {
    if (!isAllowed(p)) {
      throw new HostClientError("PermissionDenied", `path '${p}' is outside allowedRoots`);
    }
  };

  return {
    async stat(path) {
      const norm = normalizePath(path);
      if (isAllowed(norm)) return base.stat(norm);
      if (isAncestor(norm)) {
        return { kind: "Directory", size: 0, readonly: true };
      }
      throw new HostClientError("PermissionDenied", `path '${path}' is outside allowedRoots`);
    },
    async readdir(path) {
      const norm = normalizePath(path);
      if (isAllowed(norm)) return base.readdir(norm);
      if (isAncestor(norm)) {
        const prefix = norm === "/" ? "/" : `${norm}/`;
        const children = new Set<string>();
        for (const r of roots) {
          if (r.startsWith(prefix)) {
            const rest = r.slice(prefix.length).split("/")[0];
            if (rest) children.add(rest);
          }
        }
        return Array.from(children)
          .sort()
          .map((name) => ({ name, kind: "Directory", size: 0, readonly: true }));
      }
      throw new HostClientError("PermissionDenied", `path '${path}' is outside allowedRoots`);
    },
    async read(path) {
      ensureAllowed(path);
      return base.read(path);
    },
    async write(path, bytes) {
      ensureAllowed(path);
      return base.write(path, bytes);
    },
    async writeWithPolicy(path, bytes, policy) {
      ensureAllowed(path);
      return base.writeWithPolicy(path, bytes, policy);
    },
    async mkdir(path) {
      ensureAllowed(path);
      return base.mkdir(path);
    },
    async mkdirWithPolicy(path, policy) {
      ensureAllowed(path);
      return base.mkdirWithPolicy(path, policy);
    },
    async remove(path) {
      ensureAllowed(path);
      return base.remove(path);
    },
    async rename(from, to) {
      ensureAllowed(from);
      ensureAllowed(to);
      return base.rename(from, to);
    },
  };
}

function wrapJsVfsForWasm(bridge: WebShellVfsBridge): Record<string, unknown> {
  const wrap =
    <T extends unknown[], R>(fn: (...args: T) => Promise<R>) =>
    async (...args: T): Promise<R> => {
      try {
        return await fn(...args);
      } catch (err) {
        if (err instanceof HostClientError) {
          throw { code: err.code, message: err.message };
        }
        throw { code: "Backend", message: err instanceof Error ? err.message : String(err) };
      }
    };

  return {
    stat: wrap((path: string) => bridge.stat(path)),
    readdir: wrap((path: string) => bridge.readdir(path)),
    read: wrap((path: string) => bridge.read(path)),
    write: wrap((path: string, data: Uint8Array) =>
      bridge.write(path, data instanceof Uint8Array ? data : new Uint8Array(data)),
    ),
    mkdir: wrap((path: string) => bridge.mkdir(path)),
    mkdirWithPolicy: wrap((path: string, policy: string) => bridge.mkdirWithPolicy(path, policy)),
    writeWithPolicy: wrap((path: string, data: Uint8Array, policy: string) =>
      bridge.writeWithPolicy(
        path,
        data instanceof Uint8Array ? data : new Uint8Array(data),
        policy,
      ),
    ),
    remove: wrap((path: string) => bridge.remove(path)),
    rename: wrap((from: string, to: string) => bridge.rename(from, to)),
  };
}

function toU8(raw: Uint8Array | number[] | undefined): Uint8Array {
  if (!raw) return new Uint8Array(0);
  return raw instanceof Uint8Array ? raw : new Uint8Array(raw);
}

export class WebShellService {
  private static modulePromise: Promise<SpaceShellWasmModule> | null = null;
  private readonly shellSessions = new Map<number, ShellWasmSession>();
  private readonly ptySessions = new Map<number, PtyEntry>();
  private nextPtyId = 1;

  constructor(private readonly getManifest: () => HostVersionManifest | undefined) {}

  private loadModule(): Promise<SpaceShellWasmModule> {
    if (WebShellService.modulePromise) return WebShellService.modulePromise;
    const manifest = this.getManifest();
    const jsPath = manifest?.shellWasmJs || "/pkg/space_shell_wasm.js";
    const bgPath = manifest?.shellWasmBg || "/pkg/space_shell_wasm_bg.wasm";
    const jsUrl = new URL(jsPath, window.location.href).href;
    const bgUrl = new URL(bgPath, window.location.href).href;

    const promise = (async () => {
      const mod = (await import(/* @vite-ignore */ jsUrl)) as SpaceShellWasmModule;
      if (typeof mod.default === "function") {
        await mod.default(bgUrl);
      }
      return mod;
    })();
    WebShellService.modulePromise = promise;
    promise.catch(() => {
      if (WebShellService.modulePromise === promise) {
        WebShellService.modulePromise = null;
      }
    });
    return promise;
  }

  async exec(
    pid: number,
    vfs: WebShellVfsBridge,
    opts: { cwd?: string; command: string; readOnly?: boolean; allowedRoots?: string[] },
  ): Promise<{ stdout: string; stderr: string; exitCode: number; cwd: string }> {
    const mod = await this.loadModule();
    if (opts.allowedRoots && opts.allowedRoots.length > 0) {
      const scoped = wrapScopedVfs(vfs, opts.allowedRoots);
      const ephemeral = new mod.WebShellSession(wrapJsVfsForWasm(scoped));
      try {
        const res = await ephemeral.exec(opts.cwd, opts.command, Boolean(opts.readOnly));
        return {
          stdout: res.stdout ?? "",
          stderr: res.stderr ?? "",
          exitCode: res.exitCode ?? 0,
          cwd: res.cwd ?? "/",
        };
      } finally {
        try {
          ephemeral.invalidate();
          ephemeral.free();
        } catch {
          // Ignore cleanup errors.
        }
      }
    }

    let session = this.shellSessions.get(pid);
    if (!session) {
      session = new mod.WebShellSession(wrapJsVfsForWasm(vfs));
      this.shellSessions.set(pid, session);
    }
    const res = await session.exec(opts.cwd, opts.command, Boolean(opts.readOnly));
    return {
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
      exitCode: res.exitCode ?? 0,
      cwd: res.cwd ?? "/",
    };
  }

  async ptyOpen(
    pid: number,
    vfs: WebShellVfsBridge,
    opts: { initialCwd?: string; rows?: number; cols?: number },
  ): Promise<{ ptyId: number; status: "Idle" | "Exited"; exitCode?: number; output: Uint8Array }> {
    const mod = await this.loadModule();
    const term = new mod.WebTerminalSession(
      wrapJsVfsForWasm(vfs),
      opts.initialCwd,
      opts.rows ?? 24,
      opts.cols ?? 80,
    );
    const ptyId = this.nextPtyId++;
    this.ptySessions.set(ptyId, { pid, term });
    try {
      const poll = await term.runUntilIdle();
      const exited = poll.status === "exited" || poll.status === "Exited";
      return {
        ptyId,
        status: exited ? "Exited" : "Idle",
        ...(exited ? { exitCode: poll.exitCode ?? 0 } : {}),
        output: toU8(poll.output),
      };
    } catch (err) {
      this.ptySessions.delete(ptyId);
      try {
        term.invalidate();
        term.free();
      } catch {
        // Ignore cleanup errors.
      }
      throw err;
    }
  }

  private requirePty(pid: number, ptyId: number): PtyEntry {
    const entry = this.ptySessions.get(ptyId);
    if (!entry) {
      throw new HostClientError("NotFound", `pty session ${ptyId} not found`);
    }
    if (entry.pid !== pid) {
      throw new HostClientError("PermissionDenied", "pty session belongs to another process");
    }
    return entry;
  }

  async ptyWrite(
    pid: number,
    ptyId: number,
    input: Uint8Array,
  ): Promise<{ status: "Idle" | "Exited"; exitCode?: number; output: Uint8Array }> {
    const entry = this.requirePty(pid, ptyId);
    if (input.byteLength > 0) {
      entry.term.send(input);
    }
    const poll = await entry.term.runUntilIdle();
    const exited = poll.status === "exited" || poll.status === "Exited";
    return {
      status: exited ? "Exited" : "Idle",
      ...(exited ? { exitCode: poll.exitCode ?? 0 } : {}),
      output: toU8(poll.output),
    };
  }

  ptyResize(pid: number, ptyId: number, rows: number, cols: number): void {
    const entry = this.requirePty(pid, ptyId);
    entry.term.resize(rows, cols);
  }

  ptyTranscript(
    pid: number,
    ptyId: number,
  ): Array<{ command: string; output: string; outputTruncated: boolean; exitCode: number }> {
    const entry = this.requirePty(pid, ptyId);
    const list = entry.term.takeTranscript();
    return Array.isArray(list)
      ? list.map((item) => ({
          command: String(item.command ?? ""),
          output: String(item.output ?? ""),
          outputTruncated: Boolean(item.outputTruncated),
          exitCode: Number(item.exitCode ?? 0),
        }))
      : [];
  }

  ptyClose(pid: number, ptyId: number): void {
    const entry = this.ptySessions.get(ptyId);
    if (!entry) return;
    if (entry.pid !== pid) {
      throw new HostClientError("PermissionDenied", "pty session belongs to another process");
    }
    this.ptySessions.delete(ptyId);
    try {
      entry.term.invalidate();
      entry.term.free();
    } catch {
      // Ignore cleanup errors.
    }
  }

  invalidatePid(pid: number): void {
    const sh = this.shellSessions.get(pid);
    if (sh) {
      this.shellSessions.delete(pid);
      try {
        sh.invalidate();
        sh.free();
      } catch {
        // Ignore cleanup errors.
      }
    }
    for (const [id, entry] of Array.from(this.ptySessions.entries())) {
      if (entry.pid !== pid) continue;
      this.ptySessions.delete(id);
      try {
        entry.term.invalidate();
        entry.term.free();
      } catch {
        // Ignore cleanup errors.
      }
    }
  }

  disposeAll(): void {
    for (const sh of this.shellSessions.values()) {
      try {
        sh.invalidate();
        sh.free();
      } catch {
        // Ignore cleanup errors.
      }
    }
    this.shellSessions.clear();
    for (const entry of this.ptySessions.values()) {
      try {
        entry.term.invalidate();
        entry.term.free();
      } catch {
        // Ignore cleanup errors.
      }
    }
    this.ptySessions.clear();
  }
}
