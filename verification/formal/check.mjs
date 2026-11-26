import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createReadStream, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { replaceOnce } from '../mutation.mjs';
import { FORMAL_MODELS } from './mutations.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const inputDir = join(root, 'verification/formal');
const args = process.argv.slice(2);
const runMutations = args.includes('--mutations');
const keepArtifacts = process.env.NOOSALT_KEEP_FORMAL_ARTIFACTS === '1';

assert(
  args.every((arg) => arg === '--mutations'),
  `Unknown option(s): ${args.filter((a) => a !== '--mutations').join(', ')}`,
);

function resolveTool(cmd, cmdArgs) {
  const res = spawnSync(cmd, cmdArgs, {
    cwd: root,
    env: { ...process.env, LC_ALL: 'C', NO_COLOR: '1' },
    encoding: 'utf8',
  });
  assert.ifError(res.error);
  assert.equal(res.status, 0, `${cmd} ${cmdArgs.join(' ')} failed: ${res.stderr}`);
  return res.stdout.trim();
}

const tlaDir = resolveTool('mise', ['where', 'http:tlaplus']);
const jarPath = join(tlaDir, 'tla2tools.jar');
const javaBin = resolveTool('mise', ['which', 'java']);

const targetRoot = resolve(root, process.env.CARGO_TARGET_DIR ?? 'target');
const artifactRoot = join(targetRoot, 'formal');
mkdirSync(artifactRoot, { recursive: true });
const artifacts = mkdtempSync(join(artifactRoot, 'check-'));

function runTlc(runDir, moduleName, tlaSource, cfgSource, { dumpStates = false } = {}) {
  mkdirSync(runDir, { recursive: true });
  const tlaPath = join(runDir, `${moduleName}.tla`);
  const cfgPath = join(runDir, `${moduleName}.cfg`);
  writeFileSync(tlaPath, tlaSource, 'utf8');
  writeFileSync(cfgPath, cfgSource, 'utf8');

  const dumpArgs = dumpStates ? ['-dump', join(runDir, 'states.dump')] : [];
  const res = spawnSync(
    javaBin,
    [
      '-XX:+UseParallelGC',
      '-cp', jarPath,
      'tlc2.TLC',
      '-workers', '1',
      '-fp', '0',
      '-config', cfgPath,
      '-metadir', join(runDir, 'states'),
      ...dumpArgs,
      tlaPath,
    ],
    {
      cwd: root,
      env: { ...process.env, LC_ALL: 'C', NO_COLOR: '1' },
      encoding: 'utf8',
    },
  );
  assert.ifError(res.error);
  assert.equal(res.signal, null, `${moduleName} TLC killed by signal ${res.signal}`);
  return { status: res.status, output: `${res.stdout ?? ''}${res.stderr ?? ''}`, runDir };
}

let totalStates = 0;
let totalDistinct = 0;
let totalMutationsDetected = 0;

try {
  const started = performance.now();

  for (const model of FORMAL_MODELS) {
    const source = readFileSync(join(inputDir, `${model.module}.tla`), 'utf8');
    const config = readFileSync(join(inputDir, `${model.module}.cfg`), 'utf8');
    const res = runTlc(join(artifacts, model.id), model.module, source, config, { dumpStates: true });

    if (res.status !== 0) {
      process.stderr.write(res.output);
      assert.fail(`${model.module} TLC failed (exit ${res.status})`);
    }
    assert.match(res.output, /Model checking completed\. No error has been found\./, `${model.module}: TLC reported error`);
    if (/^\s*PROPERTIES\b/m.test(config)) {
      assert.match(res.output, /Finished checking temporal properties/, `${model.module}: temporal properties not checked`);
    }

    const summary = [...res.output.matchAll(/([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left on queue\./g)].at(-1);
    assert(summary, `${model.module}: missing TLC state summary`);
    const generated = Number(summary[1].replaceAll(',', ''));
    const distinct = Number(summary[2].replaceAll(',', ''));
    const left = Number(summary[3].replaceAll(',', ''));
    assert.equal(left, 0, `${model.module}: incomplete exploration (${left} states left)`);

    // Non-vacuity reachability witnesses scanned via streaming over TLC state dump (O(1) RAM)
    const remainingWitnesses = new Set(model.witnesses);
    const dumpPath = join(res.runDir, 'states.dump');
    await new Promise((resolveStream, rejectStream) => {
      let tail = '';
      const stream = createReadStream(dumpPath, { encoding: 'utf8', highWaterMark: 1024 * 1024 });
      stream.on('data', (chunk) => {
        const hay = tail + chunk;
        for (const w of [...remainingWitnesses]) {
          if (hay.includes(w)) remainingWitnesses.delete(w);
        }
        tail = hay.slice(-512);
        if (remainingWitnesses.size === 0) {
          stream.destroy();
          resolveStream();
        }
      });
      stream.on('end', resolveStream);
      stream.on('error', rejectStream);
    });
    for (const missing of remainingWitnesses) {
      assert.fail(`${model.module}: reachability witness missing from state graph: ${missing}`);
    }

    totalStates += generated;
    totalDistinct += distinct;
    console.log(
      `[OK] ${model.module}: ${distinct} distinct states (${generated} generated), ` +
      `temporal properties & ${model.witnesses.length} witnesses verified ` +
      `[${model.assertions.join(', ')}]`,
    );

    if (runMutations) {
      for (const mut of model.mutations) {
        const mutatedSource = replaceOnce(source, mut.before, mut.after);
        const mutRes = runTlc(join(artifacts, `${model.id}--${mut.name}`), model.module, mutatedSource, config);
        assert.notEqual(mutRes.status, 0, `${model.module} mutation '${mut.name}' survived model checking!`);
        if (!mut.violation.test(mutRes.output)) {
          process.stderr.write(mutRes.output);
          assert.fail(`${model.module} mutation '${mut.name}' failed on unexpected error instead of ${mut.violation}`);
        }
        totalMutationsDetected += 1;
        console.log(`  [MUTATION CAUGHT] ${model.module} :: ${mut.name}`);
      }
    }
  }

  const elapsed = ((performance.now() - started) / 1000).toFixed(2);
  console.log(
    `\nTLA+ formal protocol suite passed: ${FORMAL_MODELS.length} models, ` +
    `${totalDistinct} distinct states (${totalStates} generated)` +
    (runMutations ? `, ${totalMutationsDetected} negative mutations caught` : '') +
    ` in ${elapsed}s.`,
  );
} finally {
  if (!keepArtifacts) {
    rmSync(artifacts, { recursive: true, force: true });
  }
}
