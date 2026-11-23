import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  appendFileSync, closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { checkCoverage, encodeTraces, parseGraph, replayTraces } from './graph.mjs';
import { checkRustMutations, modelMutations, replaceOnce } from './mutations.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const inputs = join(root, 'verification/key-distribution');
const targetRoot = resolve(root, process.env.CARGO_TARGET_DIR ?? 'target');
const artifactRoot = join(targetRoot, 'formal-key-distribution');
mkdirSync(artifactRoot, { recursive: true });
const artifacts = mkdtempSync(join(artifactRoot, 'check-'));
console.log(`Key-distribution verification artifacts: ${artifacts}`);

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
  writeFileSync(join(directory, 'KeyDistribution.tla'), source);
  writeFileSync(join(directory, 'KeyDistribution.cfg'), config);
  return directory;
}

function main() {
  const args = [...new Set(
    process.argv.slice(2).map((arg) => (arg === '--tla-only' ? '--model-only' : arg)),
  )];
  assert(args.every((arg) => ['--mutations', '--model-only'].includes(arg)), 'unknown verification option');
  run('graph-parser', process.execPath, [
    '--test',
    join(root, 'verification/mutation.test.mjs'),
    join(inputs, 'graph.test.mjs'),
  ]);
  const tools = run('tlaplus-location', 'mise', ['where', 'http:tlaplus'], { captureStdout: true });
  const jar = join(tools.stdout.trim(), 'tla2tools.jar');
  const miseEnv = JSON.parse(run('mise-env', 'mise', ['env', '--json'], { captureStdout: true }).stdout);
  const source = readFileSync(join(inputs, 'KeyDistribution.tla'), 'utf8');
  const config = readFileSync(join(inputs, 'KeyDistribution.cfg'), 'utf8');

  function tlc(name, directory, failure = false) {
    return run(name, 'mise', ['exec', '--', 'java', '-XX:+UseParallelGC', '-cp', jar,
      'tlc2.TLC', '-workers', '1', '-fp', '0', '-config', join(directory, 'KeyDistribution.cfg'),
      '-metadir', join(directory, 'states'), '-dump', 'dot,actionlabels',
      join(directory, 'graph.dot'), join(directory, 'KeyDistribution.tla')], { failure });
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
  const report = {
    scenarios: 3, users: 4, shards: 2, phases: 2, devicesPerUser: 2,
    states: graph.nodes.size, edges: graph.edges.length, traces: traces.length, transitions, coverage,
  };
  writeFileSync(join(artifacts, 'coverage.json'), `${JSON.stringify(report, null, 2)}\n`);
  console.log(`KeyDistribution: TLC checked ${report.states} states and ${report.edges} transitions; ${report.traces} edge-covering traces (${transitions} replay steps).`);

  function replay(name, cwd = root, failure = false) {
    const result = run(name, 'cargo', ['test', '-p', 'replica-kernel',
      '--locked', '--test', 'conformance', 'key_distribution_conformance::replays_tlc_key_distribution_graph', '--',
      '--exact', '--ignored', '--nocapture'], {
      cwd,
      failure,
      env: {
        ...miseEnv,
        NOOSALT_KEY_DISTRIBUTION_TRACES: path,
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
      assert(result.output.includes(`Replayed ${traces.length} TLC traces and ${transitions} key-distribution transitions`), 'Rust did not replay the complete trace artifact');
    }
  }

  if (!args.includes('--model-only')) {
    replay('rust-conformance');
  }

  if (args.includes('--mutations')) {
    for (const { name, before, after, violation } of modelMutations) {
      const mutant = modelDirectory(name, replaceOnce(source, before, after), config);
      const result = tlc(name, mutant, true);
      assert.notEqual(result.status, 0, `${name} survived model checking`);
      assert.match(result.output, violation, `${name} must fail on the expected property, not a syntax/tool error`);
      console.log(`Detected ${name}.`);
    }
    if (!args.includes('--model-only')) {
      checkRustMutations(root, join(artifacts, 'rust-snapshot'), replay);
      replay('rust-after-mutations');
    }
  }

  console.log(args.includes('--model-only')
    ? 'Key-distribution models passed; Rust replay explicitly skipped (--model-only).'
    : 'Key-distribution safety, bounded progress and Rust trace conformance passed.');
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
