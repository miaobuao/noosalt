import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { isTauriRuntime } from "../transport/tauriBridge.ts";

export async function checkDesktopSelftestEnabled(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  try {
    const meta = await tauriInvoke<{ selftest?: boolean }>("host_init");
    return meta.selftest === true;
  } catch {
    return false;
  }
}

interface ChildProbeResult {
  childOrigin: string;
  hasTauriGlobal: boolean;
  hasTauriInternals: boolean;
  parentDocumentBlocked: boolean;
  sdkLoaded: boolean;
  rpcEchoOk: boolean;
  range206Status: number;
  range206Body: string;
}

export async function runDesktopIsolationSelftest(controls: {
  openDemoModal: () => void;
  closeDemoModal: () => void;
  enterSafeMode: () => void;
}): Promise<void> {
  const report: Record<string, unknown> = {
    startedAt: new Date().toISOString(),
    topOrigin: window.location.origin,
    topHref: window.location.href,
    topHasTauriInternals: "__TAURI_INTERNALS__" in window,
    step: "init",
  };

  const checkpoint = async (step: string) => {
    report.step = step;
    await tauriInvoke("host_write_selftest_report", {
      reportJson: JSON.stringify(report, null, 2),
      exitNow: false,
    }).catch(() => {});
  };

  await checkpoint("started");

  try {
    // 1. Verify Top-Layer <dialog>.showModal() + inert Stage
    controls.openDemoModal();
    await new Promise((r) => window.setTimeout(r, 120));
    const dialog = document.querySelector<HTMLDialogElement>(
      'dialog[data-testid="permission-grant-dialog"]',
    );
    report.topLayerModalOpen = Boolean(dialog?.open);
    report.topLayerModalMatchesModal = Boolean(dialog?.matches(":modal"));
    controls.closeDemoModal();
    await new Promise((r) => window.setTimeout(r, 80));
    await checkpoint("modal-checked");

    // 2. Spawn real LocalOriginServer diagnostic child surface & verify isolation + RPC + HTTP 206
    const spawned = await tauriInvoke<{
      launchUrl: string;
      origin: string;
      port: number;
    }>("host_spawn_selftest_origin");
    report.spawnedChildOrigin = spawned.origin;
    report.spawnedChildPort = spawned.port;
    await checkpoint("origin-spawned");

    const probeResult = await new Promise<ChildProbeResult>((resolve, reject) => {
      const timer = window.setTimeout(() => {
        window.removeEventListener("message", onMsg);
        reject(new Error("timed out waiting for cross-origin child iframe probe"));
      }, 8_000);

      const onMsg = (ev: MessageEvent<unknown>) => {
        if (ev.origin !== spawned.origin) return;
        const data = ev.data;
        if (!data || typeof data !== "object") return;
        const rec = data as Record<string, unknown>;
        if (rec.type !== "host-isolation-child-probe") return;
        clearTimeout(timer);
        window.removeEventListener("message", onMsg);
        resolve(rec.payload as ChildProbeResult);
      };

      window.addEventListener("message", onMsg);

      const iframe = document.createElement("iframe");
      iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
      iframe.style.position = "fixed";
      iframe.style.left = "0";
      iframe.style.top = "0";
      iframe.style.width = "320px";
      iframe.style.height = "200px";
      iframe.src = spawned.launchUrl;
      document.body.appendChild(iframe);
    });

    report.childProbe = probeResult;
    await checkpoint("child-probed");

    // 3. Verify clearOriginData & account-switch teardown
    await tauriInvoke("host_clear_origin_data", { origin: spawned.origin });
    report.clearOriginDataOk = true;
    await tauriInvoke("host_switch_account_teardown");
    report.accountSwitchTeardownOk = true;

    // 4. Verify Safe Mode mount
    controls.enterSafeMode();
    await new Promise((r) => window.setTimeout(r, 120));
    report.safeModeMounted = Boolean(
      document.querySelector('[data-testid="safe-mode-console"]'),
    );

    report.ok =
      report.topHasTauriInternals === true &&
      report.topLayerModalOpen === true &&
      report.topLayerModalMatchesModal === true &&
      probeResult.childOrigin === spawned.origin &&
      probeResult.childOrigin !== window.location.origin &&
      probeResult.hasTauriGlobal === false &&
      probeResult.hasTauriInternals === false &&
      probeResult.parentDocumentBlocked === true &&
      probeResult.sdkLoaded === true &&
      probeResult.rpcEchoOk === true &&
      probeResult.range206Status === 206 &&
      probeResult.range206Body === "234567" &&
      report.clearOriginDataOk === true &&
      report.accountSwitchTeardownOk === true &&
      report.safeModeMounted === true;
  } catch (err) {
    report.ok = false;
    report.error = err instanceof Error ? err.message : String(err);
  }

  await tauriInvoke("host_write_selftest_report", {
    reportJson: JSON.stringify(report, null, 2),
    exitNow: true,
  });
}
