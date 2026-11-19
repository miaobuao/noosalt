import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  appendFileSync, closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { encodeTraces, parseGraph, replayTraces } from './graph.mjs';
import { checkRustMutations, modelMutations, replaceOnce } from './mutations.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const inputs = join(root, 'verification/authority');
const targetRoot = resolve(root, process.env.CARGO_TARGET_DIR ?? 'target');
const artifactRoot = join(targetRoot, 'formal-authority');
mkdirSync(artifactRoot, { recursive: true });
const artifacts = mkdtempSync(join(artifactRoot, 'check-'));
console.log(`Authority verification artifacts: ${artifacts}`);

function run(name, executable, args, { cwd = root, env = {}, failure = false, captureStdout = false } = {}) {
  console.log(`Checking ${name}...`);
  const log = join(artifacts, `${name}.log`);
  const fd = openSync(log, 'w');
  let result;
  let stdout = '';
  try {
    result = spawnSync(executable, args, {
      cwd,
      env: { ...process.env, LC_ALL: 'C', CARGO_TERM_COLOR: 'never', NO_COLOR: '1', ...env },
      stdio: captureStdout ? ['ignore', 'pipe', fd] : ['ignore', fd, fd],
      encoding: captureStdout ? 'utf8' : undefined,
    });
    if (captureStdout) stdout = result.stdout ?? '';
  } finally {
    closeSync(fd);
  }
  if (captureStdout && stdout) appendFileSync(log, stdout);
  assert.ifError(result.error);
  assert.equal(result.signal, null, `${name} terminated by ${result.signal}; see ${log}`);
  const output = readFileSync(log, 'utf8');
  if (!failure && result.status !== 0) {
    process.stderr.write(output);
    assert.fail(`${name} failed (exit ${result.status}); see ${log}`);
  }
  return { status: result.status, output, stdout };
}

function modelDirectory(name, source, config) {
  const directory = join(artifacts, name);
  mkdirSync(directory);
  writeFileSync(join(directory, 'Authority.tla'), source);
  writeFileSync(join(directory, 'Authority.cfg'), config);
  return directory;
}

function checkCoverage(traces) {
  const states = traces.flat();
  const coverage = {
    observe: states.some(({ event }) => event[0] === 1),
    finish: states.some(({ event }) => event[0] === 2),
    recover: states.some(({ event }) => event[0] === 3),
    fork: states.some(({ observation }) => observation[0] === 2),
    establishedReaderDuringSeal: states.some(({ observation: o }) => o[0] === 1 && o[1] === 0 && o[2] === 2),
    newMemberBlocked: traces.some((t) => t[0].event[1] === 0 && t[1]?.event[0] === 1 && t[1].observation[1] === 1),
    recoveryClosesPending: traces.some((t) => t.some((s, i) => s.event[0] === 3 && t[i - 1].observation[7] !== 0 && s.observation[7] === 0)),
    recoveryPreservesDemotion: traces.some((t) => t[0].event[1] === 2 && t.some((s, i) =>
      s.event[0] === 3 && s.event[1] === 2 && s.event[2] === 0 &&
      t[i - 1].event.join(',') === '1,0,1,0' && s.observation[1] === 0 && s.observation[2] === 1)),
    lateSealAfterRejoin: traces.some((t) => t[0].event[1] === 0 && t.length === 5 &&
      t[1].event[0] === 1 && t[1].event[1] === 0 && t[1].event[2] !== 0 &&
      t[2].event.join(',') === '1,1,0,0' &&
      t[3].event[0] === 1 && t[3].event[1] === 2 && t[3].event[2] !== 0 &&
      t[4].event.join(',') === '2,1,0,0' && t[4].observation[1] === 1),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required witness: ${name}`);
  }
  return coverage;
}

function main() {
  assert(process.argv.slice(2).every((arg) => arg === '--mutations'), 'unknown verification option');
  run('graph-parser', process.execPath, ['--test', join(inputs, 'graph.test.mjs')]);
  const tools = run('tlaplus-location', 'mise', ['where', 'http:tlaplus'], { captureStdout: true });
  const jar = join(tools.stdout.trim(), 'tla2tools.jar');
  const miseEnv = JSON.parse(run('mise-env', 'mise', ['env', '--json'], { captureStdout: true }).stdout);
  const source = readFileSync(join(inputs, 'Authority.tla'), 'utf8');
  const config = readFileSync(join(inputs, 'Authority.cfg'), 'utf8');
  const controls = Number(config.match(/^CONSTANT MaxControls = (\d+)$/m)?.[1]);
  assert(Number.isInteger(controls) && controls >= 3 && controls < 53, 'model bound must fit safe integer projections and required witnesses');

  function tlc(name, directory, failure = false) {
    return run(name, 'mise', ['exec', '--', 'java', '-XX:+UseParallelGC', '-cp', jar,
      'tlc2.TLC', '-workers', '1', '-fp', '0', '-config', join(directory, 'Authority.cfg'),
      '-metadir', join(directory, 'states'), '-dump', 'dot,actionlabels',
      join(directory, 'graph.dot'), join(directory, 'Authority.tla')], { failure });
  }

  const directory = modelDirectory('model', source, config);
  const { output } = tlc('tlc', directory);
  assert.match(output, /Model checking completed\. No error has been found\./);
  assert.match(output, /Finished checking temporal properties/);
  const summary = [...output.matchAll(/([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left on queue\./g)].at(-1);
  assert(summary, 'missing TLC state-space summary');
  assert.equal(Number(summary[3].replaceAll(',', '')), 0, 'incomplete TLC exploration');
  const graph = parseGraph(readFileSync(join(directory, 'graph.dot'), 'utf8'));
  assert.equal(graph.nodes.size, Number(summary[2].replaceAll(',', '')), 'incomplete TLC graph dump');
  const initialStates = [...graph.nodes.values()].filter((node) => node.initial).length;
  assert.equal(graph.edges.length + initialStates, Number(summary[1].replaceAll(',', '')), 'incomplete TLC transition dump');
  const traces = replayTraces(graph);
  const coverage = checkCoverage(traces);
  const path = join(artifacts, 'traces.tsv');
  writeFileSync(path, encodeTraces(traces));
  const transitions = traces.reduce((total, trace) => total + trace.length - 1, 0);
  const report = { controls, states: graph.nodes.size, edges: graph.edges.length, traces: traces.length, transitions, coverage };
  writeFileSync(join(artifacts, 'coverage.json'), `${JSON.stringify(report, null, 2)}\n`);
  console.log(`TLC checked ${report.states} states and ${report.edges} transitions; replaying ${report.traces} edge-covering traces.`);

  function replay(name, cwd = root, failure = false) {
    const result = run(name, 'cargo', ['test', '-p', 'replica-kernel',
      '--locked', '--test', 'model', 'formal::replays_tlc_authority_graph', '--',
      '--exact', '--ignored', '--nocapture'], {
      cwd,
      failure,
      env: {
        ...miseEnv,
        NOOSALT_AUTHORITY_TRACES: path,
        NOOSALT_AUTHORITY_CONTROLS: String(controls),
        // Cargo fingerprints can use workspace-relative paths. A mutant must
        // never share build artifacts with the live workspace.
        CARGO_TARGET_DIR: cwd === root
          ? targetRoot
          : join(cwd, 'target'),
      },
    });
    if (failure) {
      assert.notEqual(result.status, 0, `${name} survived conformance checking`);
      assert.match(result.output, /TLC conformance mismatch at trace line \d+/, `${name} must fail on a projection assertion, not a build/tool error`);
      assert.match(result.output, /test result: FAILED\. 0 passed; 1 failed;/);
      console.log(`Detected ${name}.`);
    } else {
      assert.match(result.output, /test result: ok\. 1 passed; 0 failed; 0 ignored;/);
      assert(result.output.includes(`Replayed ${traces.length} TLC traces and ${transitions} authority transitions`), 'Rust did not replay the complete trace artifact');
    }
  }
  replay('rust-conformance');

  if (process.argv.includes('--mutations')) {
    for (const { name, before, after, violation } of modelMutations) {
      const mutant = modelDirectory(name, replaceOnce(source, before, after), config);
      const result = tlc(name, mutant, true);
      assert.notEqual(result.status, 0, `${name} survived model checking`);
      assert.match(result.output, violation, `${name} must fail on the expected property, not a syntax/tool error`);
      console.log(`Detected ${name}.`);
    }
    checkRustMutations(root, join(artifacts, 'rust-snapshot'), replay);
    replay('rust-after-mutations');
  }
  console.log('Authority safety, bounded progress and Rust trace conformance passed.');
}

try {
  main();
  if (process.env.NOOSALT_KEEP_FORMAL_ARTIFACTS !== '1') {
    rmSync(artifacts, { recursive: true, force: true });
  }
} catch (error) {
  console.error(error);
  console.error(`Verification failed; artifacts retained at ${artifacts}`);
  process.exitCode = 1;
}
