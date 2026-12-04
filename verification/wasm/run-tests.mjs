import { spawn } from 'node:child_process';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

function spawnCaptured(cmd, args, { cwd, env }) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ code: code ?? 1, stdout, stderr });
    });
  });
}

/**
 * Extracts compiled wasm test artifact paths from `cargo test --no-run --message-format=json` stdout.
 */
export function parseCompiledWasmTestArtifacts(stdout) {
  const artifacts = [];
  for (const line of stdout.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (msg.reason === 'compiler-artifact' && typeof msg.executable === 'string' && msg.executable.endsWith('.wasm')) {
      artifacts.push({
        name: msg.target?.name ?? msg.executable,
        executable: msg.executable,
      });
    }
  }
  return artifacts;
}

export function resolveWasmTestConcurrency(
  artifactCount,
  cpuCount,
  rawEnvConcurrency = null,
  totalMemBytes = null,
) {
  const count = Math.max(1, artifactCount);
  const parsed = rawEnvConcurrency ? Number.parseInt(String(rawEnvConcurrency), 10) : null;
  if (Number.isInteger(parsed) && parsed > 0) {
    return Math.min(count, parsed);
  }
  if (typeof totalMemBytes === 'number' && totalMemBytes > 0 && totalMemBytes <= 10 * 1024 ** 3) {
    return 1;
  }
  return Math.min(count, Math.max(1, cpuCount));
}

export async function runParallelWasmTests({
  cargoArgs,
  repoRoot = REPO_ROOT,
  runner = process.env.CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER || 'wasm-bindgen-test-runner',
  concurrency = null,
} = {}) {
  const buildArgs = ['test', ...cargoArgs, '--no-run', '--message-format=json'];
  const buildStart = Date.now();
  const build = await spawnCaptured('cargo', buildArgs, {
    cwd: repoRoot,
    env: process.env,
  });
  if (build.code !== 0) {
    if (build.stderr) process.stderr.write(build.stderr);
    if (build.stdout) process.stdout.write(build.stdout);
    throw new Error(`cargo ${buildArgs.join(' ')} failed with exit code ${build.code}`);
  }
  const buildSec = ((Date.now() - buildStart) / 1000).toFixed(2);
  const artifacts = parseCompiledWasmTestArtifacts(build.stdout);
  if (artifacts.length === 0) {
    throw new Error('No compiled .wasm test artifacts were produced.');
  }

  const workerCount = resolveWasmTestConcurrency(
    artifacts.length,
    os.cpus().length,
    concurrency ?? process.env.WASM_TEST_CONCURRENCY,
    os.totalmem(),
  );
  console.log(
    `[wasm-tests] Built ${artifacts.length} test binary(ies) in ${buildSec}s; running with concurrency ${workerCount} via ${runner}...`,
  );
  const runStart = Date.now();
  const results = Array.from({ length: artifacts.length });
  let nextIdx = 0;
  let failed = 0;
  async function runWorker() {
    while (true) {
      const idx = nextIdx;
      if (idx >= artifacts.length) return;
      nextIdx += 1;
      const art = artifacts[idx];
      const t0 = Date.now();
      const res = await spawnCaptured(runner, [art.executable], {
        cwd: repoRoot,
        env: process.env,
      });
      const sec = ((Date.now() - t0) / 1000).toFixed(2);
      const combined = `${res.stdout}\n${res.stderr}`;
      const summary = combined
        .split('\n')
        .find((line) => line.includes('test result:'))
        ?.trim();
      const entry = { ...art, ...res, sec, summary };
      results[idx] = entry;
      if (entry.code === 0) {
        console.log(`[wasm-tests] PASS ${entry.name} (${entry.sec}s) ${entry.summary ?? ''}`.trimEnd());
      } else {
        failed += 1;
        console.error(`[wasm-tests] FAIL ${entry.name} (exit ${entry.code}, ${entry.sec}s)`);
        if (entry.stdout) console.error(entry.stdout);
        if (entry.stderr) console.error(entry.stderr);
      }
    }
  }
  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));

  const totalSec = ((Date.now() - runStart) / 1000).toFixed(2);
  if (failed > 0) {
    throw new Error(`WASM tests failed in ${failed}/${results.length} binary(ies).`);
  }
  console.log(`[wasm-tests] All ${results.length} wasm test binary(ies) passed in ${totalSec}s.`);
  return results;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const cargoArgs = process.argv.slice(2);
  if (cargoArgs.length === 0) {
    throw new Error('Usage: node verification/wasm/run-tests.mjs <cargo test args...>');
  }
  await runParallelWasmTests({ cargoArgs });
}
