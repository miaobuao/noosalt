import {
  assembleSandboxedHtml,
  collectTransferables,
  isNoosaltError,
  noosalt,
  type LaunchedProcess,
  type OpenTarget,
  type SysOpenResult,
  type VfsMountInfo,
} from "@noosalt/sdk";

export interface SdkBundleAssets {
  sdkJs: string;
  loaderJs: string;
  uiKitCss: string;
}

export interface ChildHostCallbacks {
  getActivePid: () => number | null;
  onCommittedOpen: (res: SysOpenResult) => void;
  onSaveAsTarget: (pid: number, target: OpenTarget) => void;
  onMountsUpdated?: (pid: number, mounts: VfsMountInfo[]) => void;
}

const CHILD_RPC_ALLOWLIST = new Set([
  "vfs.stat",
  "vfs.readdir",
  "vfs.read",
  "vfs.write",
  "vfs.open",
  "vfs.readRange",
  "vfs.writeCas",
  "vfs.close",
  "vfs.readTips",
  "vfs.mergeWrite",
  "vfs.mkdir",
  "vfs.remove",
  "vfs.rename",
  "vfs.mounts",
  "vfs.history",
  "crdt.open",
  "crdt.edit",
  "crdt.shallowSnapshot",
  "crdt.cleanSnapshot",
  "sys.open",
  "sys.saveAs",
  "sys.requestMount",
  "sys.pickFiles",
  "sys.connect",
  "sys.disconnect",
  "pkg.listInstalled",
  "pkg.listCatalog",
  "pkg.inspect",
  "pkg.install",
  "pkg.update",
  "pkg.uninstall",
  "bindings.list",
  "bindings.set",
  "bindings.clear",
  "shell.exec",
  "shell.ptyOpen",
  "shell.ptyWrite",
  "shell.ptyResize",
  "shell.ptyTranscript",
  "shell.ptyClose",
  "members.list",
  "members.createInvite",
  "members.listGrants",
  "members.revokeGrant",
]);

export class NoosaltAppElement extends HTMLElement {
  private _port: MessagePort | null = null;

  disconnectedCallback(): void {
    if (this._port) {
      try {
        this._port.close();
      } catch {
        // Ignore close errors.
      }
      this._port = null;
    }
  }

  pushHostUpdate(meta: Record<string, unknown>): void {
    if (this._port) {
      try {
        this._port.postMessage({ event: "host-update", meta });
      } catch {
        // Ignore detached port.
      }
    }
  }

  pushSpaceChange(msg: unknown): void {
    if (this._port) {
      try {
        this._port.postMessage(
          Object.assign({ event: "space-changed" }, (msg as object) || {}),
        );
      } catch {
        // Ignore detached port.
      }
    }
  }

  pushPackagesChange(msg: unknown): void {
    if (this._port) {
      try {
        this._port.postMessage(
          Object.assign({ event: "packages-changed" }, (msg as object) || {}),
        );
      } catch {
        // Ignore detached port.
      }
    }
  }

  pushOpenTarget(target: OpenTarget): void {
    if (this._port && target) {
      try {
        this._port.postMessage({ event: "open-target", target });
      } catch {
        // Ignore detached port.
      }
    }
  }

  mountProcess(
    launchResult: LaunchedProcess,
    launchTarget: OpenTarget | null,
    sdkAssets: SdkBundleAssets,
    callbacks: ChildHostCallbacks,
  ): void {
    if (this._port) {
      try {
        this._port.close();
      } catch {
        // Ignore close errors.
      }
      this._port = null;
    }
    this.innerHTML = "";
    const iframe = document.createElement("iframe");
    iframe.setAttribute("sandbox", "allow-scripts");
    iframe.setAttribute("data-app-id", launchResult.appId);
    iframe.setAttribute("data-pid", String(launchResult.pid));
    iframe.setAttribute("data-session-id", String(launchResult.pid));

    const ch = new MessageChannel();
    this._port = ch.port1;
    const boundPid = launchResult.pid;

    ch.port1.onmessage = async (ev: MessageEvent) => {
      const msg = (ev.data || {}) as {
        id?: unknown;
        method?: unknown;
        params?: Record<string, unknown>;
      };
      if (typeof msg.id !== "number") return;
      const method = typeof msg.method === "string" ? msg.method : "";
      if (!CHILD_RPC_ALLOWLIST.has(method)) {
        ch.port1.postMessage({
          id: msg.id,
          ok: false,
          errorCode: "PermissionDenied",
          errorMessage: "permission denied: desktop-only RPC",
          error: "permission denied: desktop-only RPC",
        });
        return;
      }
      if (method === "sys.open" && boundPid !== callbacks.getActivePid()) {
        ch.port1.postMessage({
          id: msg.id,
          ok: false,
          errorCode: "PermissionDenied",
          errorMessage: "permission denied: background window cannot steal focus",
          error: "permission denied: background window cannot steal focus",
        });
        return;
      }
      try {
        const params = Object.assign({}, msg.params || {});
        if (method === "sys.open") {
          const res = await noosalt.proc.proxy<SysOpenResult>(
            boundPid,
            method,
            params,
          );
          if (res && res.status === "opened" && res.process) {
            callbacks.onCommittedOpen(res);
          }
          ch.port1.postMessage({
            id: msg.id,
            ok: true,
            result: {
              status: res && res.status ? res.status : "cancelled",
              mime: res ? res.mime : null,
              targetName: res && res.target ? res.target.name : null,
            },
          });
          return;
        }
        if (method === "sys.saveAs") {
          const target = await noosalt.proc.proxy<OpenTarget | null>(
            boundPid,
            method,
            params,
          );
          if (target) {
            callbacks.onSaveAsTarget(boundPid, target);
          }
          ch.port1.postMessage({ id: msg.id, ok: true, result: target });
          return;
        }
        if (method === "sys.requestMount") {
          const updatedMounts = await noosalt.proc.proxy<VfsMountInfo[]>(
            boundPid,
            method,
            params,
          );
          if (Array.isArray(updatedMounts)) {
            callbacks.onMountsUpdated?.(boundPid, updatedMounts);
            this.pushHostUpdate({ mounts: updatedMounts });
          }
          ch.port1.postMessage({ id: msg.id, ok: true, result: updatedMounts });
          return;
        }
        const res = await noosalt.proc.proxy(boundPid, method, params);
        const reply = { id: msg.id, ok: true, result: res };
        const transferables = collectTransferables(res);
        if (transferables.length > 0) {
          ch.port1.postMessage(reply, transferables);
        } else {
          ch.port1.postMessage(reply);
        }
      } catch (err) {
        const errorCode = isNoosaltError(err) ? err.code : "Internal";
        const errorMessage = err instanceof Error ? err.message : String(err);
        ch.port1.postMessage({
          id: msg.id,
          ok: false,
          errorCode,
          errorMessage,
          error: errorMessage,
        });
      }
    };
    ch.port1.start();

    iframe.onload = () => {
      iframe.contentWindow?.postMessage(
        {
          type: "noosalt:init",
          meta: {
            abiVersion: 1,
            pid: boundPid,
            ppid: launchResult.ppid || null,
            appId: launchResult.appId,
            name: launchResult.name,
            iconDataUrl: launchResult.iconDataUrl || null,
            accent: launchResult.accent || null,
            kind: launchResult.kind || "Gui",
            builtIn: !!launchResult.builtIn,
            mounts: launchResult.mounts || [],
            capabilities: launchResult.capabilities || [],
            launchTarget: launchTarget || null,
            env: noosalt.env(),
            tokens: noosalt.tokens(),
          },
        },
        "*",
        [ch.port2],
      );
    };

    const tokensCss = noosalt.tokensToCss(noosalt.tokens(), noosalt.env());
    iframe.srcdoc = assembleSandboxedHtml({
      entryPath: launchResult.entryPath,
      entryHtml: launchResult.entryHtml,
      appFiles: launchResult.appFiles,
      tokensCss,
      uiKitCss: launchResult.uiKit ? sdkAssets.uiKitCss : "",
      sdkJs: sdkAssets.sdkJs,
      loaderJs: sdkAssets.loaderJs,
    });
    this.appendChild(iframe);
  }
}

export function registerChildHostElement(): void {
  if (!customElements.get("noosalt-app")) {
    customElements.define("noosalt-app", NoosaltAppElement);
  }
}
