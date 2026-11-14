import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { checkCoverage, encodeTraces, parseGraph, replayTraces, scenarioCount } from './graph.mjs';
import { modelMutations, replaceOnce } from './mutations.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const inputs = join(root, 'verification/seal');
const artifactRoot = join(root, 'target/formal-seal');
mkdirSync(artifactRoot, { recursive: true });
const artifacts = mkdtempSync(join(artifactRoot, 'check-'));
console.log(`Seal verification artifacts: ${artifacts}`);

function run(name, executable, args, { failure = false, env = {} } = {}) {
  console.log(`Checking ${name}...`);
  const log = join(artifacts, `${name}.log`);
  const fd = openSync(log, 'w');
  let result;
  try {
    result = spawnSync(executable, args, {
      cwd: root,
      env: { ...process.env, LC_ALL: 'C', CARGO_TERM_COLOR: 'never', NO_COLOR: '1', ...env },
      stdio: ['ignore', fd, fd],
    });
  } finally {
    closeSync(fd);
  }
  assert.ifError(result.error);
  assert.equal(result.signal, null, `${name} terminated by ${result.signal}; see ${log}`);
  const output = readFileSync(log, 'utf8');
  if (!failure && result.status !== 0) {
    process.stderr.write(output);
    assert.fail(`${name} failed (exit ${result.status}); see ${log}`);
  }
  return { status: result.status, output };
}

function main() {
  const args = process.argv.slice(2);
  assert(args.every((arg) => ['--mutations', '--model-only'].includes(arg)), 'unknown verification option');
  run('graph-parser', process.execPath, ['--test', join(inputs, 'graph.test.mjs')]);
  const tools = run('tlaplus-location', 'mise', ['where', 'http:tlaplus']);
  const jar = join(tools.output.trim(), 'tla2tools.jar');
  const source = readFileSync(join(inputs, 'Seal.tla'), 'utf8');
  const config = readFileSync(join(inputs, 'Seal.cfg'), 'utf8');

  function tlc(name, text, failure = false) {
    const directory = join(artifacts, name);
    mkdirSync(directory);
    writeFileSync(join(directory, 'Seal.tla'), text);
    writeFileSync(join(directory, 'Seal.cfg'), config);
    const result = run(name, 'mise', ['exec', '--', 'java', '-XX:+UseParallelGC', '-cp', jar,
      'tlc2.TLC', '-workers', '1', '-fp', '0', '-config', join(directory, 'Seal.cfg'),
      '-metadir', join(directory, 'states'), '-dump', 'dot,actionlabels',
      join(directory, 'graph.dot'), join(directory, 'Seal.tla')], { failure });
    return { ...result, directory };
  }

  const { output, directory } = tlc('tlc', source);
  assert.match(output, /Model checking completed\. No error has been found\./);
  assert.match(output, /Finished checking temporal properties/);
  const summary = [...output.matchAll(/([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left on queue\./g)].at(-1);
  assert(summary, 'missing TLC state-space summary');
  const count = (value) => Number(value.replaceAll(',', ''));
  assert.equal(count(summary[3]), 0, 'incomplete TLC exploration');
  const graph = parseGraph(readFileSync(join(directory, 'graph.dot'), 'utf8'));
  assert.equal(graph.nodes.size, count(summary[2]), 'incomplete TLC graph dump');
  const roots = [...graph.nodes.values()].filter((node) => node.initial).length;
  assert.equal(graph.edges.length + roots, count(summary[1]), 'incomplete TLC transition dump');
  const traces = replayTraces(graph);
  const coverage = checkCoverage(traces);
  const path = join(artifacts, 'traces.tsv');
  writeFileSync(path, encodeTraces(traces));
  const transitions = traces.reduce((total, trace) => total + trace.length - 1, 0);
  const scenarios = Array.from({ length: scenarioCount }, (_, scenario) => {
    const selected = traces.filter((trace) => trace[0].event[1] === scenario);
    const actionOutcomes = {};
    // One initial-only trace plus one trace per raw graph edge. Count final
    // steps, not their repeated executable prefixes, for exact edge coverage.
    for (const trace of selected.filter((trace) => trace.length > 1)) {
      const node = trace.at(-1);
      const action = ['initial', 'observe', 'prove', 'authenticate', 'retain', 'plan', 'finish',
        'validate-resource', 'check-resource-evidence'][node.event[0]];
      const key = `${action}:${node.event[1]}:${node.observation[8] === 1 ? 'success' : 'rejected'}`;
      actionOutcomes[key] = (actionOutcomes[key] ?? 0) + 1;
    }
    return { scenario, states: new Set(selected.flat()).size, edges: selected.length - 1,
      traces: selected.length,
      replaySteps: selected.reduce((total, trace) => total + trace.length - 1, 0),
      actionOutcomes };
  });
  assert.equal(scenarios.reduce((sum, scenario) => sum + scenario.states, 0), graph.nodes.size);
  assert.equal(scenarios.reduce((sum, scenario) => sum + scenario.edges, 0), graph.edges.length);
  const report = { resources: 2, facts: 4, states: graph.nodes.size, edges: graph.edges.length,
    traces: traces.length, transitions, scenarios, coverage, rustReplayed: false,
    detectedModelMutations: [] };
  const reportPath = join(artifacts, 'coverage.json');
  const saveReport = () => writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
  saveReport();
  console.log(`TLC checked ${report.states} states and ${report.edges} transitions; ${report.traces} edge-covering traces (${transitions} replay steps).`);

  if (!args.includes('--model-only')) {
    const replay = run('rust-conformance', 'mise', ['exec', '--', 'cargo', 'test', '-p',
      'resource-core', '--locked', '--test', 'seal_conformance', 'replays_tlc_seal_graph',
      '--', '--exact', '--ignored', '--nocapture'], {
      env: {
        NOOSALT_SEAL_TRACES: path,
        CARGO_TARGET_DIR: resolve(root, process.env.CARGO_TARGET_DIR ?? 'target'),
      },
    });
    assert.match(replay.output, /test result: ok\. 1 passed; 0 failed; 0 ignored;/);
    assert(replay.output.includes(`Replayed ${traces.length} TLC traces and ${transitions} seal transitions`),
      'Rust did not replay the complete seal trace artifact');
    report.rustReplayed = true;
    saveReport();
  }

  if (args.includes('--mutations')) {
    for (const { name, before, after, violation } of modelMutations) {
      const result = tlc(name, replaceOnce(source, before, after), true);
      assert.notEqual(result.status, 0, `${name} survived model checking`);
      assert.match(result.output, violation, `${name} must fail on the expected property, not a tool error`);
      report.detectedModelMutations.push(name);
      saveReport();
      console.log(`Detected ${name}.`);
    }
  }
  console.log(args.includes('--model-only')
    ? 'Seal model passed; Rust replay explicitly skipped (--model-only).'
    : 'Seal safety, bounded progress and Rust trace conformance passed.');
}

try {
  main();
} catch (error) {
  console.error(error);
  console.error(`Verification failed; artifacts retained at ${artifacts}`);
  process.exitCode = 1;
}
