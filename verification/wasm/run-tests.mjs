import { spawn } from 'node:child_process';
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

export async function runParallelWasmTests({
  cargoArgs,
  repoRoot = REPO_ROOT,
  runner = process.env.CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER || 'wasm-bindgen-test-runner',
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

  console.log(
    `[wasm-tests] Built ${artifacts.length} test binary(ies) in ${buildSec}s; running in parallel via ${runner}...`,
  );
  const runStart = Date.now();
  const results = await Promise.all(
    artifacts.map(async (art) => {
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
      return { ...art, ...res, sec, summary };
    }),
  );

  let failed = 0;
  for (const r of results) {
    if (r.code === 0) {
      console.log(`[wasm-tests] PASS ${r.name} (${r.sec}s) ${r.summary ?? ''}`.trimEnd());
    } else {
      failed += 1;
      console.error(`[wasm-tests] FAIL ${r.name} (exit ${r.code}, ${r.sec}s)`);
      if (r.stdout) console.error(r.stdout);
      if (r.stderr) console.error(r.stderr);
    }
  }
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
