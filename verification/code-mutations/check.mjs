import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { CODE_SECURITY_MUTATIONS } from './mutations.mjs';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
const MAX_CAPTURED_OUTPUT_BYTES = 8 * 1024 * 1024;

export function resolveCacheBaseDir(env = process.env) {
  const override = env.CODE_MUTATION_CACHE_DIR?.trim();
  return override ? path.resolve(override) : path.join(os.tmpdir(), 'spacekernel-code-mutations-v2');
}

export function parseShardSpec(raw) {
  if (typeof raw !== 'string' || !/^\d+\/\d+$/.test(raw.trim())) {
    throw new Error(`Invalid --shard value '${raw}': expected '<index>/<total>' (e.g. '1/4').`);
  }
  const [indexStr, totalStr] = raw.trim().split('/');
  const index = Number.parseInt(indexStr, 10);
  const total = Number.parseInt(totalStr, 10);
  if (!Number.isInteger(index) || !Number.isInteger(total) || total < 1 || index < 1 || index > total) {
    throw new Error(
      `Invalid --shard value '${raw}': index must satisfy 1 <= index <= total.`,
    );
  }
  return { index, total };
}

/**
 * Applies a single mutation to `sourceText`, asserting that `before` appears
 * EXACTLY ONCE (never silently skipped or ambiguously applied).
 */
export function applyUniqueMutation(sourceText, mutant) {
  const firstIdx = sourceText.indexOf(mutant.before);
  if (firstIdx === -1) {
    throw new Error(
      `Stale code-mutation anchor for '${mutant.id}' in ${mutant.file}: pattern not found.`,
    );
  }
  const secondIdx = sourceText.indexOf(mutant.before, firstIdx + 1);
  if (secondIdx !== -1) {
    throw new Error(
      `Ambiguous code-mutation anchor for '${mutant.id}' in ${mutant.file}: matched multiple locations.`,
    );
  }
  const mutated =
    sourceText.slice(0, firstIdx) +
    mutant.after +
    sourceText.slice(firstIdx + mutant.before.length);
  if (mutated === sourceText) {
    throw new Error(`No-op code-mutation '${mutant.id}': before === after.`);
  }
  return mutated;
}

/**
 * Validates every mutation definition against current workspace sources without modifying disk.
 */
export function validateAllMutationAnchors(repoRoot = REPO_ROOT, mutations = CODE_SECURITY_MUTATIONS) {
  const seenIds = new Set();
  for (const mutant of mutations) {
    if (seenIds.has(mutant.id)) {
      throw new Error(`Duplicate code-mutation id: '${mutant.id}'`);
    }
    seenIds.add(mutant.id);
    const absPath = path.join(repoRoot, mutant.file);
    if (!existsSync(absPath)) {
      throw new Error(`Code-mutation '${mutant.id}' target file missing: ${mutant.file}`);
    }
    const text = readFileSync(absPath, 'utf8');
    applyUniqueMutation(text, mutant);
  }
}

export function countPassedTestsInCargoOutput(stdout, stderr) {
  const combined = `${stdout}\n${stderr}`;
  const matches = combined.matchAll(/test result:\s+ok\.\s+(\d+)\s+passed;/g);
  let totalPassed = 0;
  for (const match of matches) {
    totalPassed += Number.parseInt(match[1], 10);
  }
  return totalPassed;
}

export function assertBaselineExecutedTests(suiteLabel, stdout, stderr) {
  const passed = countPassedTestsInCargoOutput(stdout, stderr);
  if (passed < 1) {
    throw new Error(
      `Clean baseline for '${suiteLabel}' exited 0 but executed 0 passing tests — check test filter name!\n${stdout}\n${stderr}`,
    );
  }
  return passed;
}

/**
 * Parses standard `cargo test -p <pkg> [--locked] (--lib | --test <target>) <filter>`
 * invocations so baseline runs targeting the same binary can be coalesced.
 */
export function parseCargoTestArgs(cargoArgs) {
  if (!Array.isArray(cargoArgs) || cargoArgs[0] !== 'test') return null;
  let pkg = null;
  let targetKind = null;
  let targetName = null;
  const prefixArgs = [];
  const filters = [];

  for (let i = 1; i < cargoArgs.length; i += 1) {
    const arg = cargoArgs[i];
    if (arg === '--') {
      return null;
    }
    if ((arg === '-p' || arg === '--package') && i + 1 < cargoArgs.length) {
      pkg = cargoArgs[i + 1];
      prefixArgs.push(arg, pkg);
      i += 1;
      continue;
    }
    if (arg === '--lib') {
      targetKind = 'lib';
      prefixArgs.push(arg);
      continue;
    }
    if (arg === '--test' && i + 1 < cargoArgs.length) {
      targetKind = 'test';
      targetName = cargoArgs[i + 1];
      prefixArgs.push(arg, targetName);
      i += 1;
      continue;
    }
    if (arg.startsWith('-')) {
      prefixArgs.push(arg);
      continue;
    }
    filters.push(arg);
  }
  if (!pkg || !targetKind || filters.length === 0) return null;
  const binaryKey = `${pkg}::${targetKind}::${targetName ?? ''}`;
  return { pkg, targetKind, targetName, binaryKey, prefixArgs, filters };
}

/**
 * Coalesces baseline test runs sharing the same compiled test binary into one `cargo test`
 * invocation per binary, cutting redundant Cargo startup and link overhead.
 */
export function groupBaselineSuites(mutations) {
  const byBinary = new Map();
  const fallbackSuites = [];
  const seenFallback = new Set();

  for (const mutant of mutations) {
    const parsed = parseCargoTestArgs(mutant.cargoArgs);
    if (!parsed) {
      const key = JSON.stringify(mutant.cargoArgs);
      if (!seenFallback.has(key)) {
        seenFallback.add(key);
        fallbackSuites.push({ label: `cargo ${mutant.cargoArgs.join(' ')}`, cargoArgs: mutant.cargoArgs });
      }
      continue;
    }
    let entry = byBinary.get(parsed.binaryKey);
    if (!entry) {
      entry = {
        binaryKey: parsed.binaryKey,
        prefixArgs: parsed.prefixArgs,
        filters: new Set(),
      };
      byBinary.set(parsed.binaryKey, entry);
    }
    for (const f of parsed.filters) {
      entry.filters.add(f);
    }
  }

  const grouped = [];
  for (const entry of byBinary.values()) {
    const sortedFilters = [...entry.filters].sort();
    const cargoArgs =
      sortedFilters.length === 1
        ? ['test', ...entry.prefixArgs, sortedFilters[0]]
        : ['test', ...entry.prefixArgs, '--', ...sortedFilters];
    grouped.push({
      label: `${entry.binaryKey} (${sortedFilters.length} test${sortedFilters.length === 1 ? '' : 's'})`,
      cargoArgs,
    });
  }
  return [...grouped, ...fallbackSuites];
}

function getMutantLocalityGroupKey(mutant) {
  const parsed = parseCargoTestArgs(mutant.cargoArgs);
  // Keep all space-host mutants together so only one shard compiles desktop WebView dependencies.
  if (parsed?.pkg === 'space-host') {
    return 'pkg:space-host';
  }
  return mutant.file;
}

/**
 * Partitions mutations into `workerCount` balanced buckets while keeping mutants that edit
 * the same source file (or heavy leaf host crate) together for maximum build locality.
 */
export function partitionMutantsIntoBuckets(mutations, workerCount) {
  const jobs = Math.max(1, Math.min(workerCount, mutations.length));
  if (jobs <= 1) {
    return mutations.length > 0 ? [mutations.slice()] : [];
  }

  const byGroup = new Map();
  for (const mutant of mutations) {
    const key = getMutantLocalityGroupKey(mutant);
    const list = byGroup.get(key) ?? [];
    list.push(mutant);
    byGroup.set(key, list);
  }
  const groups = [...byGroup.values()].sort((a, b) => b.length - a.length);
  const buckets = Array.from({ length: jobs }, () => []);

  for (const group of groups) {
    let minIdx = 0;
    for (let i = 1; i < buckets.length; i += 1) {
      if (buckets[i].length < buckets[minIdx].length) {
        minIdx = i;
      }
    }
    buckets[minIdx].push(...group);
  }
  return buckets.filter((b) => b.length > 0);
}

/**
 * Selects the 1-indexed shard bucket from a deterministic balanced partition of `mutations`.
 */
export function selectMutationShard(mutations, shard) {
  const parsed = typeof shard === 'string' ? parseShardSpec(shard) : shard;
  const buckets = partitionMutantsIntoBuckets(mutations, parsed.total);
  return buckets[parsed.index - 1] ?? [];
}

/**
 * Classifies a cargo test execution on a mutated file:
 * - `SURVIVED`: tests passed (exit 0) -> coverage gap!
 * - `COMPILE_ERROR`: mutant failed to compile instead of failing a test -> invalid/broken mutant!
 * - `KILLED`: mutant compiled cleanly and failed at least one test assertion -> valid kill!
 */
export function classifyMutantResult(exitCode, stdout = '', stderr = '') {
  if (exitCode === 0) return 'SURVIVED';
  const combined = `${stdout}\n${stderr}`;
  if (
    /error: could not compile /.test(combined) ||
    /error\[E\d{4}\]:/.test(combined)
  ) {
    return 'COMPILE_ERROR';
  }
  if (/test result: FAILED\./.test(combined)) {
    return 'KILLED';
  }
  return 'COMPILE_ERROR';
}

/**
 * Evaluates mutation execution results and throws if any mutant survived or failed to compile.
 */
export function evaluateMutationOutcomes(outcomes) {
  const compileErrors = outcomes.filter((o) => o.status === 'COMPILE_ERROR');
  if (compileErrors.length > 0) {
    const details = compileErrors
      .map((s) => `  - [${s.layer}] ${s.id} (${s.file}): mutant failed to compile (not a valid test kill)`)
      .join('\n');
    throw new Error(
      `Code-level security mutation gate FAILED: ${compileErrors.length} mutant(s) had COMPILE_ERROR!\n${details}`,
    );
  }
  const survivors = outcomes.filter((o) => o.status !== 'KILLED');
  if (survivors.length > 0) {
    const details = survivors
      .map((s) => `  - [${s.layer}] ${s.id} (${s.file}): ${s.invariant}`)
      .join('\n');
    throw new Error(
      `Code-level security mutation gate FAILED: ${survivors.length} mutant(s) SURVIVED!\n${details}`,
    );
  }
}

function listTrackedWorkspaceFiles(repoRoot) {
  const trackedRaw = execFileSync(
    'git',
    ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
    {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    },
  );
  return [...new Set(trackedRaw.split('\0').filter(Boolean))].filter((rel) =>
    existsSync(path.join(repoRoot, rel)),
  );
}

/**
 * Writes `content` to `filePath` and advances its mtime monotonically beyond `minMtimeSec`
 * (and beyond its previous mtime) so Cargo's fingerprint check NEVER skips recompiling
 * a mutated or restored file due to coarse filesystem timestamp resolution.
 */
function writeWithMonotonicMtime(filePath, content, minMtimeSec) {
  let prevMtimeSec = 0;
  try {
    prevMtimeSec = statSync(filePath).mtimeMs / 1000;
  } catch {
    // File does not exist yet.
  }
  // Unlink first if it is a hardlink/symlink so the real workspace file is NEVER modified.
  try {
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || st.nlink > 1) {
      unlinkSync(filePath);
    }
  } catch {
    // Not present yet.
  }
  writeFileSync(filePath, content);
  const nextSec = Math.max(Date.now() / 1000, prevMtimeSec + 0.01, minMtimeSec + 0.01);
  utimesSync(filePath, nextSec, nextSec);
  return nextSec;
}

function walkMirrorFiles(dir, baseDir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    const rel = path.relative(baseDir, full);
    if (rel === path.join('crates', 'sys-apps', 'dist')) continue;
    if (entry.isSymbolicLink() || entry.isFile()) {
      out.push(rel);
    } else if (entry.isDirectory()) {
      walkMirrorFiles(full, baseDir, out);
    }
  }
  return out;
}

/**
 * Synchronizes a persistent per-worker mirror directory to match the clean workspace
 * byte-for-byte. Only files whose content actually changed are rewritten (preserving
 * incremental build fingerprints for untouched crates), while any changed or previously
 * mutated file gets a strictly newer mtime so Cargo never reuses a stale mutated binary.
 */
function syncCleanMirror(repoRoot, mirrorDir, trackedFiles) {
  mkdirSync(mirrorDir, { recursive: true });
  const wanted = new Set(trackedFiles);

  // Remove stale files that no longer exist in the workspace.
  for (const existingRel of walkMirrorFiles(mirrorDir, mirrorDir)) {
    if (!wanted.has(existingRel)) {
      rmSync(path.join(mirrorDir, existingRel), { force: true });
    }
  }

  let latestMtimeSec = Date.now() / 1000;
  for (const rel of trackedFiles) {
    const src = path.join(repoRoot, rel);
    const dst = path.join(mirrorDir, rel);
    const srcBuf = readFileSync(src);
    let unchanged = false;
    if (existsSync(dst)) {
      try {
        const st = lstatSync(dst);
        if (st.isFile() && !st.isSymbolicLink() && st.nlink === 1 && st.size === srcBuf.length) {
          const dstBuf = readFileSync(dst);
          unchanged = dstBuf.equals(srcBuf);
        }
      } catch {
        unchanged = false;
      }
    }
    if (!unchanged) {
      mkdirSync(path.dirname(dst), { recursive: true });
      latestMtimeSec = writeWithMonotonicMtime(dst, srcBuf, latestMtimeSec);
    }
  }

  // Mirror built sys-apps dist if present (gitignored) so workspace crates stay intact.
  const distSrc = path.join(repoRoot, 'crates/sys-apps/dist');
  const distDst = path.join(mirrorDir, 'crates/sys-apps/dist');
  if (existsSync(distSrc)) {
    mkdirSync(path.dirname(distDst), { recursive: true });
    try {
      const st = lstatSync(distDst);
      if (!st.isSymbolicLink()) {
        rmSync(distDst, { recursive: true, force: true });
        symlinkSync(distSrc, distDst);
      }
    } catch {
      symlinkSync(distSrc, distDst);
    }
  }
  return latestMtimeSec;
}

// Keep third-party crates at opt-level=2 (from Cargo.toml) while compiling mutated workspace
// crates at opt-level=0 so single-line security mutant rebuilds avoid repeating LLVM -O2 passes.
const MUTATED_WORKSPACE_OPT0_CONFIG_ARGS = [
  'protocol-core',
  'replica-kernel',
  'node-substrate',
  'driver-storage',
  'peer-fabric',
  'space-vfs',
].flatMap((pkg) => ['--config', `profile.test.package.${pkg}.opt-level=0`]);

function runCargoAsync(cargoArgs, { cwd, env }) {
  return new Promise((resolve, reject) => {
    const child = spawn('cargo', [...MUTATED_WORKSPACE_OPT0_CONFIG_ARGS, ...cargoArgs], {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    const appendBounded = (buf, chunk) => {
      if (buf.length >= MAX_CAPTURED_OUTPUT_BYTES) return buf;
      const text = chunk.toString('utf8');
      const remaining = MAX_CAPTURED_OUTPUT_BYTES - buf.length;
      return remaining >= text.length ? buf + text : buf + text.slice(0, remaining);
    };
    child.stdout.on('data', (chunk) => {
      stdout = appendBounded(stdout, chunk);
    });
    child.stderr.on('data', (chunk) => {
      stderr = appendBounded(stderr, chunk);
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ status: code ?? 1, stdout, stderr });
    });
  });
}

async function runWorkerBucket({
  workerIndex,
  cacheBaseDir,
  repoRoot,
  trackedFiles,
  mutants,
  cargoBuildJobs,
}) {
  const mirrorDir = path.join(cacheBaseDir, `mirror-w${workerIndex}`);
  const isolatedTargetDir = path.join(cacheBaseDir, `target-w${workerIndex}`);
  mkdirSync(isolatedTargetDir, { recursive: true });

  let mtimeClockSec = syncCleanMirror(repoRoot, mirrorDir, trackedFiles);
  const workerEnv = {
    ...process.env,
    CARGO_TARGET_DIR: isolatedTargetDir,
    CARGO_BUILD_JOBS: String(cargoBuildJobs),
  };

  // Step 1: Verify coalesced clean baselines for this worker's bucket BEFORE mutating.
  const baselineSuites = groupBaselineSuites(mutants);
  for (const suite of baselineSuites) {
    const startMs = Date.now();
    const base = await runCargoAsync(suite.cargoArgs, {
      cwd: mirrorDir,
      env: workerEnv,
    });
    const elapsedSec = ((Date.now() - startMs) / 1000).toFixed(1);
    if (base.status !== 0) {
      throw new Error(
        `[w${workerIndex}] Clean baseline failed for '${suite.label}' (${elapsedSec}s):\n${base.stdout}\n${base.stderr}`,
      );
    }
    const passedCount = assertBaselineExecutedTests(suite.label, base.stdout, base.stderr);
    console.log(
      `[code-mutations] [w${workerIndex}] BASELINE OK: ${suite.label} (${passedCount} passed, ${elapsedSec}s)`,
    );
  }

  // Step 2: Apply each security mutant in isolation and verify it compiles and is KILLED by tests.
  const outcomes = [];
  for (const mutant of mutants) {
    const targetFile = path.join(mirrorDir, mutant.file);
    const originalText = readFileSync(path.join(repoRoot, mutant.file), 'utf8');
    const mutatedText = applyUniqueMutation(originalText, mutant);

    mtimeClockSec = writeWithMonotonicMtime(targetFile, mutatedText, mtimeClockSec);
    let res;
    const startMs = Date.now();
    try {
      res = await runCargoAsync(mutant.cargoArgs, {
        cwd: mirrorDir,
        env: workerEnv,
      });
    } finally {
      // Restore clean file copy inside mirror immediately with strictly newer mtime.
      mtimeClockSec = writeWithMonotonicMtime(targetFile, originalText, mtimeClockSec);
    }
    const elapsedSec = ((Date.now() - startMs) / 1000).toFixed(1);
    const status = classifyMutantResult(res.status, res.stdout, res.stderr);
    console.log(
      `[code-mutations] [w${workerIndex}] ${status} [${mutant.layer}] ${mutant.id} (${elapsedSec}s)`,
    );
    outcomes.push({
      id: mutant.id,
      layer: mutant.layer,
      file: mutant.file,
      invariant: mutant.invariant,
      status,
      killed: status === 'KILLED',
      exitCode: res.status,
    });
  }
  return outcomes;
}

export async function runCodeSecurityMutations({
  repoRoot = REPO_ROOT,
  mutations = CODE_SECURITY_MUTATIONS,
  filterId = null,
  shard = null,
  jobs = null,
} = {}) {
  const filtered = filterId
    ? mutations.filter((m) => m.id === filterId || m.id.includes(filterId))
    : mutations;
  if (filtered.length === 0) {
    throw new Error(`No code-level mutations matched filter '${filterId}'.`);
  }

  validateAllMutationAnchors(repoRoot, filtered);

  const parsedShard = shard ? (typeof shard === 'string' ? parseShardSpec(shard) : shard) : null;
  const selected = parsedShard ? selectMutationShard(filtered, parsedShard) : filtered;
  if (selected.length === 0) {
    if (!filterId) {
      throw new Error(
        `Shard ${parsedShard.index}/${parsedShard.total} received 0 mutations out of ${filtered.length}.`,
      );
    }
    console.log(
      `[code-mutations] Shard ${parsedShard.index}/${parsedShard.total} has 0 mutations for filter '${filterId}'; skipping.`,
    );
    return [];
  }

  const cacheBaseDir = resolveCacheBaseDir();
  const cpuCount = Math.max(1, os.cpus().length);
  const envJobs = process.env.CODE_MUTATIONS_JOBS
    ? Number.parseInt(process.env.CODE_MUTATIONS_JOBS, 10)
    : null;
  const defaultJobs =
    selected.length <= 2 ? 1 : Math.min(4, Math.max(1, Math.floor(cpuCount / 3)));
  const requestedJobs =
    Number.isInteger(jobs) && jobs > 0
      ? jobs
      : Number.isInteger(envJobs) && envJobs > 0
        ? envJobs
        : defaultJobs;

  const buckets = partitionMutantsIntoBuckets(selected, requestedJobs);
  const workerCount = buckets.length;
  const cargoBuildJobs = Math.max(2, Math.floor(cpuCount / workerCount));
  const trackedFiles = listTrackedWorkspaceFiles(repoRoot);
  const shardSuffix = parsedShard ? ` [shard ${parsedShard.index}/${parsedShard.total}]` : '';

  console.log(
    `[code-mutations] Running ${selected.length} security mutant(s)${shardSuffix} across ${workerCount} parallel worker(s) (CARGO_BUILD_JOBS=${cargoBuildJobs}, cache=${cacheBaseDir})...`,
  );

  const bucketOutcomes = await Promise.all(
    buckets.map((mutants, workerIndex) =>
      runWorkerBucket({
        workerIndex,
        cacheBaseDir,
        repoRoot,
        trackedFiles,
        mutants,
        cargoBuildJobs,
      }),
    ),
  );
  const outcomes = bucketOutcomes.flat();

  evaluateMutationOutcomes(outcomes);
  console.log(
    `code-mutations: ok (${outcomes.length}/${outcomes.length} cross-layer security mutants${shardSuffix} compiled cleanly and killed by tests).`,
  );
  return outcomes;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const filterArg = process.argv.find((a) => a.startsWith('--filter='));
  const filterId = filterArg ? filterArg.slice('--filter='.length) : null;
  const shardArg = process.argv.find((a) => a.startsWith('--shard='));
  const shard = shardArg ? parseShardSpec(shardArg.slice('--shard='.length)) : null;
  const jobsArg = process.argv.find((a) => a.startsWith('--jobs='));
  const jobs = jobsArg ? Number.parseInt(jobsArg.slice('--jobs='.length), 10) : null;
  const checkAnchorsOnly = process.argv.includes('--anchors-only');
  if (checkAnchorsOnly) {
    validateAllMutationAnchors(REPO_ROOT, CODE_SECURITY_MUTATIONS);
    console.log(
      `code-mutations: anchors ok (${CODE_SECURITY_MUTATIONS.length} unique anchors verified).`,
    );
  } else {
    await runCodeSecurityMutations({ filterId, shard, jobs });
  }
}
