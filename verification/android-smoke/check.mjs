import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const brand = JSON.parse(
  fs.readFileSync(path.join(repoRoot, "brand.json"), "utf8"),
);
const PACKAGE_ID = brand.bundleId.android;
const MAIN_ACTIVITY = `${PACKAGE_ID}/.MainActivity`;

function escapeRegex(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function resolveDefaultApkPath() {
  const outRoot = path.join(
    repoRoot,
    "apps/host/src-tauri/gen/android/app/build/outputs/apk",
  );
  for (const rel of [
    "universal/release/app-universal-release.apk",
    "x86_64/release/app-x86_64-release.apk",
    "arm64/release/app-arm64-release.apk",
    "universal/debug/app-universal-debug.apk",
  ]) {
    const candidate = path.join(outRoot, rel);
    if (fs.existsSync(candidate)) return candidate;
  }
  return path.join(outRoot, "universal/release/app-universal-release.apk");
}

function parseArgs(argv) {
  const opts = {
    apkPath: process.env.APP_APK_PATH || resolveDefaultApkPath(),
    avdName: process.env.ANDROID_AVD || "",
    serial: process.env.ANDROID_SERIAL || "",
    screenshotsDir:
      process.env.ANDROID_SMOKE_SHOTS_DIR ||
      path.join("/tmp", `android-smoke-${Date.now()}`),
    keepEmulator: false,
    bootTimeoutSec: Number(process.env.ANDROID_BOOT_TIMEOUT_SEC || 180),
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--apk" && argv[i + 1]) opts.apkPath = path.resolve(argv[++i]);
    else if (arg === "--avd" && argv[i + 1]) opts.avdName = argv[++i];
    else if (arg === "--serial" && argv[i + 1]) opts.serial = argv[++i];
    else if (arg === "--screenshots-dir" && argv[i + 1])
      opts.screenshotsDir = path.resolve(argv[++i]);
    else if (arg === "--keep-emulator") opts.keepEmulator = true;
    else if (arg === "--boot-timeout" && argv[i + 1])
      opts.bootTimeoutSec = Number(argv[++i]) || 180;
  }
  return opts;
}

function resolveAndroidSdkRoot() {
  const candidates = [];
  if (process.env.ANDROID_HOME) candidates.push(process.env.ANDROID_HOME);
  if (process.env.ANDROID_SDK_ROOT) candidates.push(process.env.ANDROID_SDK_ROOT);

  const localProps = path.join(repoRoot, "apps/host/src-tauri/gen/android/local.properties");
  if (fs.existsSync(localProps)) {
    const text = fs.readFileSync(localProps, "utf8");
    const match = text.match(/^\s*sdk\.dir\s*=\s*(.+)\s*$/m);
    if (match?.[1]) {
      candidates.push(match[1].trim().replace(/\\:/g, ":"));
    }
  }

  const miseAndroidDir = path.join(
    os.homedir(),
    ".local/share/mise/installs/android-sdk",
  );
  if (fs.existsSync(miseAndroidDir)) {
    const entries = fs.readdirSync(miseAndroidDir).sort().reverse();
    for (const entry of entries) {
      candidates.push(path.join(miseAndroidDir, entry));
    }
  }
  candidates.push(path.join(os.homedir(), "Android/Sdk"));
  candidates.push("/usr/lib/android-sdk");

  for (const dir of candidates) {
    if (dir && fs.existsSync(path.join(dir, "platform-tools/adb"))) {
      return dir;
    }
  }
  throw new Error(
    "Unable to locate Android SDK (adb not found). Set ANDROID_HOME or configure apps/host/src-tauri/gen/android/local.properties.",
  );
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function runCmd(bin, args, options = {}) {
  return execFileSync(bin, args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    ...options,
  });
}

function adb(adbBin, serial, args, options = {}) {
  const fullArgs = serial ? ["-s", serial, ...args] : args;
  return runCmd(adbBin, fullArgs, options);
}

function adbBytes(adbBin, serial, args) {
  const fullArgs = serial ? ["-s", serial, ...args] : args;
  return execFileSync(adbBin, fullArgs, {
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 32 * 1024 * 1024,
  });
}

function listOnlineDevices(adbBin) {
  const out = runCmd(adbBin, ["devices"]);
  const devices = [];
  for (const line of out.split(/\r?\n/).slice(1)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const [serial, state] = trimmed.split(/\s+/);
    if (serial && state === "device") {
      devices.push(serial);
    }
  }
  return devices;
}

function listAvds(emulatorBin) {
  if (!fs.existsSync(emulatorBin)) return [];
  const out = runCmd(emulatorBin, ["-list-avds"]);
  return out
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function inspectApkZipEntries(apkPath) {
  try {
    return runCmd("python3", [
      "-c",
      "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); print('\\n'.join(z.namelist()))",
      apkPath,
    ]);
  } catch {
    return "";
  }
}

function captureScreenshot(adbBin, serial, destPath) {
  const png = adbBytes(adbBin, serial, ["exec-out", "screencap", "-p"]);
  if (
    png.byteLength < 64 ||
    png[0] !== 0x89 ||
    png[1] !== 0x50 ||
    png[2] !== 0x4e ||
    png[3] !== 0x47
  ) {
    throw new Error(`Invalid PNG screencap captured for ${destPath}`);
  }
  fs.writeFileSync(destPath, png);
  return png.byteLength;
}

function dumpUiXml(adbBin, serial) {
  try {
    adb(adbBin, serial, [
      "shell",
      "uiautomator",
      "dump",
      "/sdcard/app_ui_dump.xml",
    ]);
    return adb(adbBin, serial, ["shell", "cat", "/sdcard/app_ui_dump.xml"]);
  } catch {
    return "";
  }
}

export function parseUiNodes(xml) {
  const nodes = [];
  const regex = /<node\b([^>]+)\/?>/g;
  let match;
  while ((match = regex.exec(xml)) !== null) {
    const attrs = match[1] || "";
    const getAttr = (name) => {
      const m = attrs.match(new RegExp(`${name}="([^"]*)"`));
      return m ? m[1] : "";
    };
    const boundsStr = getAttr("bounds");
    const bm = boundsStr.match(/\[(\d+),(\d+)\]\[(\d+),(\d+)\]/);
    const bounds = bm
      ? {
          left: Number(bm[1]),
          top: Number(bm[2]),
          right: Number(bm[3]),
          bottom: Number(bm[4]),
          cx: Math.round((Number(bm[1]) + Number(bm[3])) / 2),
          cy: Math.round((Number(bm[2]) + Number(bm[4])) / 2),
        }
      : null;
    nodes.push({
      text: getAttr("text"),
      contentDesc: getAttr("content-desc"),
      className: getAttr("class"),
      packageName: getAttr("package"),
      clickable: getAttr("clickable") === "true",
      editable: getAttr("class").includes("EditText"),
      bounds,
    });
  }
  return nodes;
}

export function findFatalLogLines(logcatText, packageId = PACKAGE_ID) {
  const anrPattern = new RegExp(`ANR in ${escapeRegex(packageId)}\\b`, "i");
  const nativeFatalPatterns = [
    /FATAL EXCEPTION/i,
    /AndroidRuntime.*FATAL/i,
    /Fatal signal \d+/i,
    /UnsatisfiedLinkError/i,
    /panicked at /i,
    /Abort message:/i,
    anrPattern,
  ];
  const webViewFatalPatterns = [
    /\bCONSOLE\(\d+\)\].*(?:Uncaught|TypeError|ReferenceError|SyntaxError|RangeError|Unhandled promise rejection|FATAL)/i,
    /Uncaught (?:Error|TypeError|ReferenceError|SyntaxError|RangeError|DOMException|EvalError|URIError)/i,
    /WebView.*(?:RenderProcessGone|render process gone|Failed to load)/i,
    /cr_AwContents.*(?:render process gone|crash)/i,
  ];

  const hits = [];
  for (const line of logcatText.split(/\r?\n/)) {
    const matchesNativeScope =
      line.includes(packageId) ||
      line.includes("space_host") ||
      line.includes("tauri") ||
      line.includes("WebView") ||
      line.includes("AndroidRuntime") ||
      line.includes("DEBUG") ||
      line.includes("libc");
    if (matchesNativeScope && nativeFatalPatterns.some((re) => re.test(line))) {
      hits.push(line);
      continue;
    }

    const matchesWebViewScope =
      line.includes("chromium") ||
      line.includes("WebView") ||
      line.includes("cr_AwContents") ||
      line.includes(packageId);
    if (matchesWebViewScope && webViewFatalPatterns.some((re) => re.test(line))) {
      hits.push(line);
    }
  }
  return hits;
}

async function waitForRenderedUi(adbBin, serial, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let lastXml = "";
  let lastNodes = [];
  while (Date.now() < deadline) {
    lastXml = dumpUiXml(adbBin, serial);
    lastNodes = parseUiNodes(lastXml);
    const appNodes = lastNodes.filter(
      (n) => !n.packageName || n.packageName === PACKAGE_ID,
    );
    const labeled = appNodes.filter((n) => n.text || n.contentDesc);
    if (appNodes.length > 0 && labeled.length > 0) {
      return { xml: lastXml, nodes: lastNodes, appNodes, labeledNodes: labeled };
    }
    await sleep(1000);
  }
  return {
    xml: lastXml,
    nodes: lastNodes,
    appNodes: lastNodes.filter((n) => !n.packageName || n.packageName === PACKAGE_ID),
    labeledNodes: lastNodes.filter(
      (n) => (!n.packageName || n.packageName === PACKAGE_ID) && (n.text || n.contentDesc),
    ),
  };
}

function findPrimaryCta(labeledNodes) {
  const ctaPattern = /(create|continue|start|enter|创建|开始)/i;
  return (
    labeledNodes.find((n) => {
      const label = `${n.text} ${n.contentDesc}`;
      return n.bounds && ctaPattern.test(label);
    }) ??
    labeledNodes.find(
      (n) =>
        n.bounds &&
        n.clickable &&
        n.bounds.right > n.bounds.left &&
        n.bounds.bottom > n.bounds.top,
    ) ??
    null
  );
}

async function waitForEmulatorReady(
  adbBin,
  serial,
  timeoutSec,
  emuState = null,
) {
  const deadline = Date.now() + timeoutSec * 1000;
  let targetSerial = serial;

  while (Date.now() < deadline) {
    if (emuState?.exited) {
      const logTail =
        emuState.logPath && fs.existsSync(emuState.logPath)
          ? fs.readFileSync(emuState.logPath, "utf8").slice(-2000)
          : "";
      throw new Error(
        `Android emulator exited prematurely (code=${emuState.exitCode}).\n${logTail}`,
      );
    }
    if (!targetSerial) {
      const online = listOnlineDevices(adbBin);
      if (online.length > 0) {
        targetSerial = online[0];
      }
    }
    if (targetSerial) {
      try {
        const boot = adb(adbBin, targetSerial, [
          "shell",
          "getprop",
          "sys.boot_completed",
        ]).trim();
        if (boot === "1") {
          const pmCheck = adb(adbBin, targetSerial, [
            "shell",
            "pm",
            "path",
            "android",
          ]).trim();
          if (pmCheck.startsWith("package:")) {
            return targetSerial;
          }
        }
      } catch {
        // Still booting
      }
    }
    await sleep(1500);
  }
  throw new Error(`Timed out after ${timeoutSec}s waiting for Android emulator to boot.`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(opts.apkPath)) {
    throw new Error(`APK not found: ${opts.apkPath}`);
  }

  const apkBytes = fs.readFileSync(opts.apkPath);
  const apkSha256 = crypto.createHash("sha256").update(apkBytes).digest("hex");
  const zipList = inspectApkZipEntries(opts.apkPath);
  const hasX86Bridge = zipList.includes("lib/x86_64/libspace_host_lib.so");
  const hasArm64Bridge = zipList.includes("lib/arm64-v8a/libspace_host_lib.so");
  if (zipList && !hasX86Bridge && !hasArm64Bridge) {
    throw new Error("APK is missing libspace_host_lib.so native libraries.");
  }

  const sdkRoot = resolveAndroidSdkRoot();
  const adbBin = path.join(sdkRoot, "platform-tools/adb");
  const emulatorBin = path.join(sdkRoot, "emulator/emulator");
  fs.mkdirSync(opts.screenshotsDir, { recursive: true });

  runCmd(adbBin, ["start-server"]);

  let serial = opts.serial;
  let spawnedEmulator = null;
  let bootedByScript = false;

  if (!serial) {
    const existing = listOnlineDevices(adbBin);
    if (existing.length > 0) {
      serial = existing[0];
      console.log(`[android-smoke] Reusing online device: ${serial}`);
    } else {
      const avds = listAvds(emulatorBin);
      if (avds.length === 0) {
        throw new Error(`No Android AVDs found via ${emulatorBin} -list-avds`);
      }
      const chosenAvd =
        opts.avdName ||
        (avds.includes("profile_api35") ? "profile_api35" : avds[0]);
      console.log(`[android-smoke] Booting headless AVD: ${chosenAvd}`);
      const emuLogPath = path.join(opts.screenshotsDir, "emulator.log");
      const logFd = fs.openSync(emuLogPath, "w");
      spawnedEmulator = spawn(
        emulatorBin,
        [
          "-avd",
          chosenAvd,
          "-no-window",
          "-no-audio",
          "-no-boot-anim",
          "-gpu",
          "swiftshader_indirect",
          "-no-snapshot-save",
        ],
        {
          env: {
            ...process.env,
            ANDROID_HOME: sdkRoot,
            ANDROID_SDK_ROOT: sdkRoot,
          },
          stdio: ["ignore", logFd, logFd],
          detached: true,
        },
      );
      const emuState = { exited: false, exitCode: null, logPath: emuLogPath };
      spawnedEmulator.on("exit", (code) => {
        emuState.exited = true;
        emuState.exitCode = code;
      });
      bootedByScript = true;
      serial = await waitForEmulatorReady(
        adbBin,
        "",
        opts.bootTimeoutSec,
        emuState,
      );
      console.log(`[android-smoke] Emulator booted and ready: ${serial}`);
    }
  } else {
    serial = await waitForEmulatorReady(adbBin, serial, opts.bootTimeoutSec);
  }

  try {
    const deviceAbi = adb(adbBin, serial, [
      "shell",
      "getprop",
      "ro.product.cpu.abi",
    ]).trim();
    const apiLevel = adb(adbBin, serial, [
      "shell",
      "getprop",
      "ro.build.version.sdk",
    ]).trim();
    console.log(
      `[android-smoke] Target device ${serial} (API ${apiLevel}, ABI ${deviceAbi})`,
    );

    // Wake and unlock screen
    try {
      adb(adbBin, serial, ["shell", "input", "keyevent", "KEYCODE_WAKEUP"]);
      adb(adbBin, serial, ["shell", "wm", "dismiss-keyguard"]);
      adb(adbBin, serial, ["shell", "settings", "put", "global", "window_animation_scale", "0"]);
      adb(adbBin, serial, ["shell", "settings", "put", "global", "transition_animation_scale", "0"]);
      adb(adbBin, serial, ["shell", "settings", "put", "global", "animator_duration_scale", "0"]);
    } catch {
      // Non-fatal on restricted devices
    }

    // Clean uninstall previous version if present, then install release APK
    try {
      adb(adbBin, serial, ["uninstall", PACKAGE_ID]);
    } catch {
      // Not previously installed
    }

    console.log(`[android-smoke] Installing ${opts.apkPath} (${(apkBytes.byteLength / (1024 * 1024)).toFixed(1)} MB)…`);
    const installOut = adb(adbBin, serial, ["install", "-r", "-g", opts.apkPath], {
      timeout: 180_000,
    });
    if (!installOut.includes("Success")) {
      throw new Error(`adb install failed: ${installOut}`);
    }

    const installedPath = adb(adbBin, serial, ["shell", "pm", "path", PACKAGE_ID]).trim();
    if (!installedPath.startsWith("package:")) {
      throw new Error(`Package not registered after install: ${installedPath}`);
    }

    // Clear logcat and launch MainActivity
    adb(adbBin, serial, ["logcat", "-c"]);
    const launchOut = adb(adbBin, serial, [
      "shell",
      "am",
      "start",
      "-W",
      "-S",
      "-n",
      MAIN_ACTIVITY,
    ]);
    if (!launchOut.includes("Status: ok")) {
      throw new Error(`Activity launch did not return Status: ok:\n${launchOut}`);
    }
    const totalTimeMatch = launchOut.match(/TotalTime:\s*(\d+)/);
    const launchTotalTimeMs = totalTimeMatch ? Number(totalTimeMatch[1]) : null;
    console.log(
      `[android-smoke] Launched ${MAIN_ACTIVITY} (TotalTime=${launchTotalTimeMs ?? "?"}ms)`,
    );

    // Wait for Tauri WebView + Rust host runtime + initial rendered UI hierarchy
    await sleep(4000);

    const pid1 = adb(adbBin, serial, ["shell", "pidof", PACKAGE_ID]).trim();
    if (!pid1) {
      const log = adb(adbBin, serial, ["logcat", "-d"]);
      throw new Error(`App process exited shortly after launch.\nLogcat tail:\n${log.slice(-4000)}`);
    }

    const shot1 = path.join(opts.screenshotsDir, "01-launch.png");
    captureScreenshot(adbBin, serial, shot1);

    const { xml: uiXml1, nodes: uiNodes1, labeledNodes: labeledNodes1 } =
      await waitForRenderedUi(adbBin, serial, 15_000);
    console.log(
      `[android-smoke] Launch UI hierarchy: ${uiNodes1.length} nodes (${labeledNodes1.length} labeled)`,
    );
    if (uiNodes1.length === 0 || labeledNodes1.length === 0) {
      throw new Error(
        `Rendered WebView UI hierarchy is empty after launch (nodes=${uiNodes1.length}, labeled=${labeledNodes1.length}).`,
      );
    }

    // Require an actual interactive CTA / control and assert that tapping it produces a UI update.
    const ctaCandidate = findPrimaryCta(labeledNodes1);
    if (!ctaCandidate?.bounds) {
      const labelsPreview = labeledNodes1
        .slice(0, 12)
        .map((n) => n.text || n.contentDesc)
        .join(", ");
      throw new Error(
        `No interactive primary CTA found in rendered WebView UI hierarchy (labels: ${labelsPreview}).`,
      );
    }

    const ctaLabel = ctaCandidate.text || ctaCandidate.contentDesc;
    console.log(
      `[android-smoke] Tapping UI element "${ctaLabel}" at (${ctaCandidate.bounds.cx}, ${ctaCandidate.bounds.cy})`,
    );
    adb(adbBin, serial, [
      "shell",
      "input",
      "tap",
      String(ctaCandidate.bounds.cx),
      String(ctaCandidate.bounds.cy),
    ]);
    await sleep(3000);

    const pidAfterInteract = adb(adbBin, serial, ["shell", "pidof", PACKAGE_ID]).trim();
    if (!pidAfterInteract) {
      throw new Error(`App process died immediately after tapping "${ctaLabel}".`);
    }

    const uiXml2 = dumpUiXml(adbBin, serial);
    const uiNodes2 = parseUiNodes(uiXml2);
    if (uiNodes2.length === 0) {
      throw new Error(`UI hierarchy became empty after tapping "${ctaLabel}".`);
    }
    if (uiXml2 === uiXml1) {
      throw new Error(
        `Tapping primary CTA "${ctaLabel}" at (${ctaCandidate.bounds.cx}, ${ctaCandidate.bounds.cy}) produced no UI state change.`,
      );
    }

    const shot2 = path.join(opts.screenshotsDir, "02-post-interact.png");
    captureScreenshot(adbBin, serial, shot2);

    // Background -> Foreground resume stability check
    adb(adbBin, serial, ["shell", "input", "keyevent", "KEYCODE_HOME"]);
    await sleep(1500);
    const resumeOut = adb(adbBin, serial, [
      "shell",
      "am",
      "start",
      "-W",
      "-n",
      MAIN_ACTIVITY,
    ]);
    if (!resumeOut.includes("Status: ok")) {
      throw new Error(`App resume failed:\n${resumeOut}`);
    }
    await sleep(2500);

    const pid2 = adb(adbBin, serial, ["shell", "pidof", PACKAGE_ID]).trim();
    if (!pid2) {
      throw new Error("App process died after background/foreground resume.");
    }
    const shot3 = path.join(opts.screenshotsDir, "03-resumed.png");
    captureScreenshot(adbBin, serial, shot3);

    // Inspect logcat for any native crash, unsatisfied link, ANR, Rust panic, or WebView JS error
    const logcat = adb(adbBin, serial, ["logcat", "-d"]);
    fs.writeFileSync(path.join(opts.screenshotsDir, "logcat.txt"), logcat, "utf8");
    const fatals = findFatalLogLines(logcat, PACKAGE_ID);
    if (fatals.length > 0) {
      throw new Error(
        `Fatal errors detected in logcat:\n${fatals.slice(0, 20).join("\n")}`,
      );
    }

    const summary = {
      ok: true,
      apkPath: opts.apkPath,
      apkSizeMb: Number((apkBytes.byteLength / (1024 * 1024)).toFixed(2)),
      apkSha256,
      abis: { arm64: hasArm64Bridge, x86_64: hasX86Bridge },
      device: { serial, apiLevel, abi: deviceAbi },
      launchTotalTimeMs,
      pidInitial: pid1,
      pidAfterResume: pid2,
      uiNodeCount: uiNodes1.length,
      postInteractUiNodeCount: uiNodes2.length,
      interactedCta: ctaLabel,
      screenshots: [shot1, shot2, shot3],
    };
    console.log("[android-smoke] PASS\n" + JSON.stringify(summary, null, 2));
  } finally {
    if (bootedByScript && !opts.keepEmulator) {
      console.log(`[android-smoke] Shutting down emulator ${serial}…`);
      try {
        adb(adbBin, serial, ["emu", "kill"]);
      } catch {
        // Ignore if already stopped
      }
      if (spawnedEmulator?.pid) {
        try {
          process.kill(-spawnedEmulator.pid, "SIGTERM");
        } catch {
          // Ignore if already exited
        }
      }
    }
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error("[android-smoke] FAILED:", err?.message || err);
    process.exit(1);
  });
}
