import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

/**
 * Parses crate specs passed on the CLI: `<crate>` or `<crate>:stubbing`.
 */
export function parseKaniCrateSpecs(rawArgs) {
  const specs = [];
  for (const token of rawArgs) {
    if (!token || token.startsWith('-')) continue;
    const [crateName, ...flags] = token.split(':');
    if (!crateName) continue;
    const extraArgs = [];
    for (const flag of flags) {
      if (flag === 'stubbing') {
        extraArgs.push('-Z', 'stubbing');
      } else {
        throw new Error(`Unknown Kani crate flag '${flag}' in '${token}'`);
      }
    }
    specs.push({ crateName, extraArgs });
  }
  return specs;
}

/**
 * Splits `totalCpus` evenly across `slotCount` concurrent Kani slots so active CBMC
 * processes stay bounded by available CPU cores without starving or oversubscribing.
 */
export function computeSlotJobBudgets(totalCpus, slotCount, maxTotalJobs = null) {
  const cpus = Math.max(1, totalCpus);
  const cappedTotal =
    Number.isInteger(maxTotalJobs) && maxTotalJobs > 0
      ? Math.min(cpus, maxTotalJobs)
      : cpus;
  const slots = Math.max(1, Math.min(slotCount, cappedTotal));
  const base = Math.max(1, Math.floor(cappedTotal / slots));
  const rem = Math.max(0, cappedTotal - base * slots);
  return Array.from({ length: slots }, (_, idx) => base + (idx < rem ? 1 : 0));
}

function runCargoKani({ crateName, extraArgs, jobs, targetDir, cwd }) {
  return new Promise((resolve, reject) => {
    const args = [
      'kani',
      '-p',
      crateName,
      '-j',
      String(jobs),
      '--output-format=terse',
      '--target-dir',
      targetDir,
      ...extraArgs,
    ];
    const startMs = Date.now();
    const child = spawn('cargo', args, {
      cwd,
      env: process.env,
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
      const elapsedSec = ((Date.now() - startMs) / 1000).toFixed(1);
      resolve({ crateName, code: code ?? 1, elapsedSec, stdout, stderr, args });
    });
  });
}

function extractSummaryLine(stdout, stderr) {
  const combined = `${stdout}\n${stderr}`;
  const summary = combined
    .split('\n')
    .reverse()
    .find((line) => line.includes('Complete -'));
  return summary ? summary.trim() : null;
}

export async function runParallelKani({
  specs,
  repoRoot = REPO_ROOT,
  slots = null,
} = {}) {
  if (!Array.isArray(specs) || specs.length === 0) {
    throw new Error('No Kani crate specs provided.');
  }
  const cpuCount = Math.max(1, os.cpus().length);
  const envMaxJobs = process.env.KANI_MAX_JOBS
    ? Number.parseInt(process.env.KANI_MAX_JOBS, 10)
    : null;
  // Cap concurrent CBMC solvers to 1 on low-RAM hosts (e.g. 7 GiB GitHub runners) to prevent OOM.
  const maxTotalJobs =
    Number.isInteger(envMaxJobs) && envMaxJobs > 0
      ? envMaxJobs
      : os.totalmem() <= 10 * 1024 ** 3
        ? 1
        : null;
  const envSlots = process.env.KANI_SLOTS ? Number.parseInt(process.env.KANI_SLOTS, 10) : null;
  const defaultSlots = Math.min(
    specs.length,
    Math.min(3, Math.max(1, Math.floor(cpuCount / 4))),
  );
  const requestedSlots = Math.min(
    specs.length,
    Number.isInteger(slots) && slots > 0
      ? slots
      : Number.isInteger(envSlots) && envSlots > 0
        ? envSlots
        : defaultSlots,
  );
  const slotBudgets = computeSlotJobBudgets(cpuCount, requestedSlots, maxTotalJobs);
  const slotCount = slotBudgets.length;
  const baseTargetDir = process.env.CARGO_TARGET_DIR
    ? path.resolve(process.env.CARGO_TARGET_DIR)
    : path.join(repoRoot, 'target');

  console.log(
    `[kani] Running ${specs.length} crate(s) across ${slotCount} concurrent slot(s) (per-slot -j budgets: ${slotBudgets.join(', ')})...`,
  );

  let nextIdx = 0;
  const results = [];
  const overallStart = Date.now();

  async function workerLoop(slotIndex) {
    const slotTargetDir = path.join(baseTargetDir, `kani-slot-${slotIndex}`);
    mkdirSync(slotTargetDir, { recursive: true });
    const jobs = slotBudgets[slotIndex];

    while (true) {
      const myIdx = nextIdx;
      if (myIdx >= specs.length) return;
      nextIdx += 1;
      const spec = specs[myIdx];
      console.log(`[kani] [slot ${slotIndex}] START ${spec.crateName} (-j ${jobs})`);
      const res = await runCargoKani({
        crateName: spec.crateName,
        extraArgs: spec.extraArgs,
        jobs,
        targetDir: slotTargetDir,
        cwd: repoRoot,
      });
      results.push(res);
      const summary = extractSummaryLine(res.stdout, res.stderr);
      if (res.code === 0) {
        console.log(
          `[kani] [slot ${slotIndex}] OK ${spec.crateName} (${res.elapsedSec}s)${summary ? ` — ${summary}` : ''}`,
        );
      } else {
        console.error(
          `[kani] [slot ${slotIndex}] FAILED ${spec.crateName} (exit ${res.code}, ${res.elapsedSec}s)`,
        );
      }
    }
  }

  await Promise.all(Array.from({ length: slotCount }, (_, i) => workerLoop(i)));

  const failed = results.filter((r) => r.code !== 0);
  const totalSec = ((Date.now() - overallStart) / 1000).toFixed(1);
  if (failed.length > 0) {
    for (const f of failed) {
      console.error(`\n=== Kani failure output: ${f.crateName} ===`);
      if (f.stdout) console.error(f.stdout);
      if (f.stderr) console.error(f.stderr);
    }
    throw new Error(
      `Kani verification failed for ${failed.length} crate(s): ${failed.map((f) => f.crateName).join(', ')}`,
    );
  }
  console.log(`[kani] All ${results.length} crate(s) verified cleanly in ${totalSec}s.`);
  return results;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const slotsArg = argv.find((a) => a.startsWith('--slots='));
  const slots = slotsArg ? Number.parseInt(slotsArg.slice('--slots='.length), 10) : null;
  const crateArg = argv.find((a) => a.startsWith('--crate='));
  const filterCrate = crateArg ? crateArg.slice('--crate='.length) : null;
  const allSpecs = parseKaniCrateSpecs(argv);
  const specs = filterCrate ? allSpecs.filter((s) => s.crateName === filterCrate) : allSpecs;
  await runParallelKani({ specs, slots });
}
