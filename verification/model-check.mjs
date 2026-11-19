import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { replaceOnce } from './mutation.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

// One gate implementation for complete TLC graph dumps, strict trace coverage,
// real API replay, mutation checks and explicitly marked model-only reports.
export function checkModels({ label, artifactDirectory, graphTests, models }) {
  const targetRoot = resolve(root, process.env.CARGO_TARGET_DIR ?? 'target');
  const artifactRoot = join(targetRoot, artifactDirectory.replace(/^target\//, ''));
  mkdirSync(artifactRoot, { recursive: true });
  const artifacts = mkdtempSync(join(artifactRoot, 'check-'));
  console.log(`${label} verification artifacts: ${artifacts}`);
  const args = process.argv.slice(2);
  let jar;

  function run(name, executable, args, { failure = false, env = {}, captureStdout = false } = {}) {
    console.log(`Checking ${name}...`);
    const log = join(artifacts, `${name}.log`);
    const fd = openSync(log, 'w');
    let result;
    let stdout = '';
    try {
      result = spawnSync(executable, args, {
        cwd: root,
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

  function verifyModel(model) {
    const source = readFileSync(join(root, model.inputs, `${model.module}.tla`), 'utf8');
    const config = readFileSync(join(root, model.inputs, `${model.module}.cfg`), 'utf8');

    function tlc(name, text, failure = false) {
      const directory = join(artifacts, name);
      mkdirSync(directory);
      writeFileSync(join(directory, `${model.module}.tla`), text);
      writeFileSync(join(directory, `${model.module}.cfg`), config);
      const result = run(name, 'mise', ['exec', '--', 'java', '-XX:+UseParallelGC', '-cp', jar,
        'tlc2.TLC', '-workers', '1', '-fp', '0', '-config', join(directory, `${model.module}.cfg`),
        '-metadir', join(directory, 'states'), '-dump', 'dot,actionlabels',
        join(directory, 'graph.dot'), join(directory, `${model.module}.tla`)], { failure });
      return { ...result, directory };
    }

    const { output, directory } = tlc(model.name, source);
    assert.match(output, /Model checking completed\. No error has been found\./);
    if (model.progress !== false) assert.match(output, /Finished checking temporal properties/);
    const summary = [...output.matchAll(/([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left on queue\./g)].at(-1);
    assert(summary, 'missing TLC state-space summary');
    const count = (value) => Number(value.replaceAll(',', ''));
    assert.equal(count(summary[3]), 0, 'incomplete TLC exploration');
    const graph = model.graph.parseGraph(readFileSync(join(directory, 'graph.dot'), 'utf8'));
    assert.equal(graph.nodes.size, count(summary[2]), 'incomplete TLC graph dump');
    const roots = [...graph.nodes.values()].filter((node) => node.initial).length;
    assert.equal(graph.edges.length + roots, count(summary[1]), 'incomplete TLC transition dump');
    const traces = model.graph.replayTraces(graph);
    const coverage = model.graph.checkCoverage(traces);
    const path = join(artifacts, model.trace);
    writeFileSync(path, model.graph.encodeTraces(traces));
    const transitions = traces.reduce((total, trace) => total + trace.length - 1, 0);
    const scenarios = Array.from({ length: model.graph.scenarioCount }, (_, scenario) => {
      const selected = traces.filter((trace) => trace[0].event[1] === scenario);
      const actionOutcomes = {};
      // One initial-only trace plus one trace per raw graph edge. Count final
      // steps, not their repeated executable prefixes, for exact edge coverage.
      for (const trace of selected.filter((trace) => trace.length > 1)) {
        const node = trace.at(-1);
        const action = model.actions[node.event[0]];
        const success = (model.success ?? ((result) => result === 1))(node.observation[model.resultIndex]);
        const key = `${action}:${node.event[1]}:${success ? 'success' : 'rejected'}`;
        actionOutcomes[key] = (actionOutcomes[key] ?? 0) + 1;
      }
      return { scenario, states: new Set(selected.flat()).size, edges: selected.length - 1,
        traces: selected.length,
        replaySteps: selected.reduce((total, trace) => total + trace.length - 1, 0),
        actionOutcomes };
    });
    assert.equal(scenarios.reduce((sum, scenario) => sum + scenario.states, 0), graph.nodes.size);
    assert.equal(scenarios.reduce((sum, scenario) => sum + scenario.edges, 0), graph.edges.length);
    const report = { ...model.dimensions, progressChecked: model.progress !== false, states: graph.nodes.size, edges: graph.edges.length,
      traces: traces.length, transitions, scenarios, coverage, rustReplayed: false,
      detectedModelMutations: [] };
    const reportPath = join(artifacts, model.report);
    const saveReport = () => writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
    saveReport();
    console.log(`${model.module}: TLC checked ${report.states} states and ${report.edges} transitions; ${report.traces} edge-covering traces (${transitions} replay steps).`);

    if (!args.includes('--model-only')) {
      const replay = run(model.cargoLog, 'mise', ['exec', '--', 'cargo', 'test', '-p',
        model.package ?? 'replica-kernel', '--locked', '--test', model.test, model.function,
        '--', '--exact', '--ignored', '--nocapture'], {
        env: {
          [model.env]: path,
          CARGO_TARGET_DIR: targetRoot,
        },
      });
      assert.match(replay.output, /test result: ok\. 1 passed; 0 failed; 0 ignored;/);
      assert(replay.output.includes(`Replayed ${traces.length} TLC traces and ${transitions} ${model.replayLabel} transitions`),
        `Rust did not replay the complete ${model.module} trace artifact`);
      report.rustReplayed = true;
      saveReport();
    }

    if (args.includes('--mutations')) {
      for (const { name, before, after, violation } of model.mutations) {
        const result = tlc(name, replaceOnce(source, before, after), true);
        assert.notEqual(result.status, 0, `${name} survived model checking`);
        assert.match(result.output, violation, `${name} must fail on the expected property, not a tool error`);
        report.detectedModelMutations.push(name);
        saveReport();
        console.log(`Detected ${name}.`);
      }
    }
  }

  try {
    assert(args.every((arg) => ['--mutations', '--model-only'].includes(arg)), 'unknown verification option');
    run('graph-parser', process.execPath, ['--test', join(root, 'verification/mutation.test.mjs'),
      ...graphTests.map((path) => join(root, path))]);
    const tools = run('tlaplus-location', 'mise', ['where', 'http:tlaplus'], { captureStdout: true });
    jar = join(tools.stdout.trim(), 'tla2tools.jar');
    for (const model of models) verifyModel(model);
    console.log(args.includes('--model-only')
      ? `${label} models passed; Rust replay explicitly skipped (--model-only).`
      : `${label} safety${models.every((model) => model.progress !== false) ? ', bounded progress' : ''} and Rust trace conformance passed.`);
    if (process.env.NOOSALT_KEEP_FORMAL_ARTIFACTS !== '1') {
      rmSync(artifacts, { recursive: true, force: true });
    }
  } catch (error) {
    console.error(error);
    console.error(`Verification failed; artifacts retained at ${artifacts}`);
    process.exitCode = 1;
  }
}
