import os from "node:os";
import { chromium, defineConfig } from "@playwright/test";
import { resolveChromiumExecutable } from "./static-server.mjs";

// Keep TMPDIR short so Chromium's SingletonSocket stays under Linux's 108-byte path limit.
process.env.TMPDIR = "/tmp";

const executablePath = resolveChromiumExecutable(chromium);
const defaultWorkers = Math.min(4, Math.max(2, Math.floor(os.cpus().length / 2)));
const workers = process.env.PW_WORKERS ? Number(process.env.PW_WORKERS) : defaultWorkers;

export default defineConfig({
  testDir: "./tests",
  testMatch: "**/*.spec.mjs",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  workers,
  timeout: 150_000,
  expect: {
    timeout: 25_000,
  },
  reporter: [["list"]],
  outputDir: "../../.playwright-results",
  globalSetup: "./global-setup.mjs",
  use: {
    browserName: "chromium",
    headless: true,
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write", "microphone"],
    launchOptions: {
      executablePath,
      args: [
        "--use-fake-device-for-media-stream",
        "--use-fake-ui-for-media-stream",
      ],
    },
  },
});
