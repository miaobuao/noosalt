import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { CODE_SECURITY_MUTATIONS } from './mutations.mjs';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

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

/**
 * Builds an isolated mirror of all tracked files using hardlinks (zero mutation to real workspace,
 * works directly on uncommitted working-tree edits, <100ms setup).
 */
function createIsolatedMirror(repoRoot) {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'spacekernel-code-mut-'));
  const trackedRaw = execFileSync(
    'git',
    ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
    {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    },
  );
  const trackedFiles = [...new Set(trackedRaw.split('\0').filter(Boolean))];
  for (const rel of trackedFiles) {
    const src = path.join(repoRoot, rel);
    if (!existsSync(src)) continue;
    const dst = path.join(tmpDir, rel);
    mkdirSync(path.dirname(dst), { recursive: true });
    try {
      linkSync(src, dst);
    } catch {
      cpSync(src, dst);
    }
  }
  // Mirror built sys-apps dist if present (gitignored) so workspace crates stay intact.
  const distSrc = path.join(repoRoot, 'crates/sys-apps/dist');
  const distDst = path.join(tmpDir, 'crates/sys-apps/dist');
  if (existsSync(distSrc) && !existsSync(distDst)) {
    mkdirSync(path.dirname(distDst), { recursive: true });
    symlinkSync(distSrc, distDst);
  }
  return tmpDir;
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

export function runCodeSecurityMutations({
  repoRoot = REPO_ROOT,
  mutations = CODE_SECURITY_MUTATIONS,
  filterId = null,
} = {}) {
  const selected = filterId
    ? mutations.filter((m) => m.id === filterId || m.id.includes(filterId))
    : mutations;
  if (selected.length === 0) {
    throw new Error(`No code-level mutations matched filter '${filterId}'.`);
  }

  validateAllMutationAnchors(repoRoot, selected);

  const mirrorDir = createIsolatedMirror(repoRoot);
  const isolatedTargetDir = path.join(os.tmpdir(), 'spacekernel-code-mutations-target');
  const outcomes = [];

  try {
    // Step 1: Verify clean baseline passes for every unique targeted test suite BEFORE mutating.
    const seenSuites = new Set();
    for (const mutant of selected) {
      const suiteKey = JSON.stringify(mutant.cargoArgs);
      if (seenSuites.has(suiteKey)) continue;
      seenSuites.add(suiteKey);
      const startMs = Date.now();
      const base = spawnSync('cargo', mutant.cargoArgs, {
        cwd: mirrorDir,
        env: {
          ...process.env,
          CARGO_TARGET_DIR: isolatedTargetDir,
        },
        encoding: 'utf8',
      });
      const elapsedSec = ((Date.now() - startMs) / 1000).toFixed(1);
      if (base.status !== 0) {
        throw new Error(
          `Clean baseline failed for 'cargo ${mutant.cargoArgs.join(' ')}' (${elapsedSec}s):\n${base.stdout}\n${base.stderr}`,
        );
      }
      console.log(`[code-mutations] BASELINE OK: cargo ${mutant.cargoArgs.join(' ')} (${elapsedSec}s)`);
    }

    // Step 2: Apply each security mutant in isolation and verify it compiles and is KILLED by tests.
    for (const mutant of selected) {
      const targetFile = path.join(mirrorDir, mutant.file);
      const originalText = readFileSync(path.join(repoRoot, mutant.file), 'utf8');
      const mutatedText = applyUniqueMutation(originalText, mutant);

      // Unlink hardlink before writing so the real workspace file is NEVER touched.
      unlinkSync(targetFile);
      writeFileSync(targetFile, mutatedText, 'utf8');

      const startMs = Date.now();
      const res = spawnSync('cargo', mutant.cargoArgs, {
        cwd: mirrorDir,
        env: {
          ...process.env,
          CARGO_TARGET_DIR: isolatedTargetDir,
        },
        encoding: 'utf8',
      });
      const elapsedSec = ((Date.now() - startMs) / 1000).toFixed(1);

      // Restore clean file copy inside mirror immediately before next mutant.
      unlinkSync(targetFile);
      writeFileSync(targetFile, originalText, 'utf8');

      const status = classifyMutantResult(res.status, res.stdout, res.stderr);
      console.log(
        `[code-mutations] ${status} [${mutant.layer}] ${mutant.id} (${elapsedSec}s)`,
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
  } finally {
    rmSync(mirrorDir, { recursive: true, force: true });
  }

  evaluateMutationOutcomes(outcomes);
  console.log(
    `code-mutations: ok (${outcomes.length}/${outcomes.length} cross-layer security mutants compiled cleanly and killed by tests).`,
  );
  return outcomes;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const filterArg = process.argv.find((a) => a.startsWith('--filter='));
  const filterId = filterArg ? filterArg.slice('--filter='.length) : null;
  const checkAnchorsOnly = process.argv.includes('--anchors-only');
  if (checkAnchorsOnly) {
    validateAllMutationAnchors(REPO_ROOT, CODE_SECURITY_MUTATIONS);
    console.log(
      `code-mutations: anchors ok (${CODE_SECURITY_MUTATIONS.length} unique anchors verified).`,
    );
  } else {
    runCodeSecurityMutations({ filterId });
  }
}
