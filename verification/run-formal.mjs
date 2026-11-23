import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { availableParallelism } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const CACHE_SCHEMA_VERSION = 'v1';

// Unified registry of all 33 TLA+ formal models across the 27 verification suites.
const MODELS = [
  {
    id: 'anti-entropy-cursor',
    module: 'AntiEntropyCursor',
    inputs: 'verification/anti-entropy-cursor',
    graphPath: 'verification/anti-entropy-cursor/graph.mjs',
    env: 'NOOSALT_ANTI_ENTROPY_CURSOR_TRACES',
    replayLabel: 'anti-entropy-cursor',
    progress: true,
  },
  {
    id: 'authority',
    module: 'Authority',
    inputs: 'verification/authority',
    graphPath: 'verification/authority/graph.mjs',
    env: 'NOOSALT_AUTHORITY_TRACES',
    replayLabel: 'authority',
    progress: true,
    authorityControls: true,
  },
  {
    id: 'body-check',
    module: 'BodyCheck',
    inputs: 'verification/body-check',
    graphPath: 'verification/body-check/graph.mjs',
    env: 'NOOSALT_BODY_CHECK_TRACES',
    replayLabel: 'body-check',
    progress: true,
  },
  {
    id: 'custody-service',
    module: 'CustodyService',
    inputs: 'verification/custody-service',
    graphPath: 'verification/custody-service/graph.mjs',
    env: 'NOOSALT_CUSTODY_SERVICE_TRACES',
    replayLabel: 'custody-service',
    progress: true,
  },
  {
    id: 'device-session',
    module: 'DeviceSession',
    inputs: 'verification/device-session',
    graphPath: 'verification/device-session/graph.mjs',
    env: 'NOOSALT_DEVICE_SESSION_TRACES',
    replayLabel: 'device-session',
    progress: true,
  },
  {
    id: 'domain-control',
    module: 'DomainControl',
    inputs: 'verification/domain-control',
    graphPath: 'verification/domain-control/graph.mjs',
    env: 'NOOSALT_DOMAIN_CONTROL_TRACES',
    replayLabel: 'domain-control',
    progress: true,
  },
  {
    id: 'domain-user-control',
    module: 'DomainUserControl',
    inputs: 'verification/domain-control',
    graphPath: 'verification/domain-control/participant-graph.mjs',
    env: 'NOOSALT_DOMAIN_USER_CONTROL_TRACES',
    replayLabel: 'domain-user-control',
    progress: true,
  },
  {
    id: 'domain-control-round',
    module: 'DomainControlRound',
    inputs: 'verification/domain-control',
    graphPath: 'verification/domain-control/round-graph.mjs',
    env: 'NOOSALT_DOMAIN_CONTROL_ROUND_TRACES',
    replayLabel: 'domain-control-round',
    progress: true,
  },
  {
    id: 'fetch-events',
    module: 'FetchEvents',
    inputs: 'verification/fetch-events',
    graphPath: 'verification/fetch-events/graph.mjs',
    env: 'NOOSALT_FETCH_EVENTS_TRACES',
    replayLabel: 'fetch-events',
    progress: false,
  },
  {
    id: 'fetch-driver',
    module: 'FetchDriver',
    inputs: 'verification/fetch-events',
    graphPath: 'verification/fetch-events/driver-graph.mjs',
    env: 'NOOSALT_FETCH_DRIVER_TRACES',
    replayLabel: 'fetch-driver',
    progress: false,
  },
  {
    id: 'fetch-schedule',
    module: 'FetchSchedule',
    inputs: 'verification/fetch-schedule',
    graphPath: 'verification/fetch-schedule/graph.mjs',
    env: 'NOOSALT_FETCH_SCHEDULE_TRACES',
    replayLabel: 'fetch-schedule',
    progress: true,
  },
  {
    id: 'fetch-sources',
    module: 'FetchSources',
    inputs: 'verification/fetch-sources',
    graphPath: 'verification/fetch-sources/graph.mjs',
    env: 'NOOSALT_FETCH_SOURCES_TRACES',
    replayLabel: 'fetch-sources',
    progress: true,
  },
  {
    id: 'file-fetch',
    module: 'FileFetch',
    inputs: 'verification/file-fetch',
    graphPath: 'verification/file-fetch/graph.mjs',
    env: 'NOOSALT_FILE_FETCH_TRACES',
    replayLabel: 'file-fetch',
    progress: false,
  },
  {
    id: 'file-protection',
    module: 'FileProtection',
    inputs: 'verification/file-protection',
    graphPath: 'verification/file-protection/graph.mjs',
    env: 'NOOSALT_FILE_PROTECTION_TRACES',
    replayLabel: 'file-protection',
    progress: true,
  },
  {
    id: 'gossip-rotation',
    module: 'GossipRotation',
    inputs: 'verification/gossip-rotation',
    graphPath: 'verification/gossip-rotation/graph.mjs',
    env: 'NOOSALT_GOSSIP_ROTATION_TRACES',
    replayLabel: 'gossip-rotation',
    progress: true,
  },
  {
    id: 'key-distribution',
    module: 'KeyDistribution',
    inputs: 'verification/key-distribution',
    graphPath: 'verification/key-distribution/graph.mjs',
    env: 'NOOSALT_KEY_DISTRIBUTION_TRACES',
    replayLabel: 'key-distribution',
    progress: true,
  },
  {
    id: 'pairing-outbox',
    module: 'PairingOutbox',
    inputs: 'verification/pairing-outbox',
    graphPath: 'verification/pairing-outbox/graph.mjs',
    env: 'NOOSALT_PAIRING_OUTBOX_TRACES',
    replayLabel: 'pairing-outbox',
    progress: true,
  },
  {
    id: 'process-manager',
    module: 'ProcessManager',
    inputs: 'verification/process-manager',
    graphPath: 'verification/process-manager/graph.mjs',
    env: 'NOOSALT_PROCESS_MANAGER_TRACES',
    replayLabel: 'process-manager',
    progress: true,
    sdkReplay: true,
  },
  {
    id: 'recovery-session',
    module: 'RecoverySession',
    inputs: 'verification/recovery-session',
    graphPath: 'verification/recovery-session/graph.mjs',
    env: 'NOOSALT_RECOVERY_SESSION_TRACES',
    replayLabel: 'recovery-session',
    progress: true,
  },
  {
    id: 'replica-body',
    module: 'ReplicaBody',
    inputs: 'verification/replica-body',
    graphPath: 'verification/replica-body/graph.mjs',
    env: 'NOOSALT_REPLICA_BODY_TRACES',
    replayLabel: 'replica-body',
    progress: true,
  },
  {
    id: 'replica-source',
    module: 'ReplicaSource',
    inputs: 'verification/replica-body',
    graphPath: 'verification/replica-body/source-graph.mjs',
    env: 'NOOSALT_REPLICA_SOURCE_TRACES',
    replayLabel: 'replica-source',
    progress: true,
  },
  {
    id: 'replica-demand',
    module: 'ReplicaDemand',
    inputs: 'verification/replica-demand',
    graphPath: 'verification/replica-demand/graph.mjs',
    env: 'NOOSALT_REPLICA_DEMAND_TRACES',
    replayLabel: 'replica-demand',
    progress: true,
  },
  {
    id: 'replica-inventory',
    module: 'ReplicaInventory',
    inputs: 'verification/replica-inventory',
    graphPath: 'verification/replica-inventory/graph.mjs',
    env: 'NOOSALT_REPLICA_INVENTORY_TRACES',
    replayLabel: 'replica-inventory',
    progress: true,
  },
  {
    id: 'replica-metadata',
    module: 'ReplicaMetadata',
    inputs: 'verification/replica-metadata',
    graphPath: 'verification/replica-metadata/graph.mjs',
    env: 'NOOSALT_REPLICA_METADATA_TRACES',
    replayLabel: 'replica-metadata',
    progress: true,
  },
  {
    id: 'retention-lease',
    module: 'RetentionLease',
    inputs: 'verification/retention-lease',
    graphPath: 'verification/retention-lease/graph.mjs',
    env: 'NOOSALT_RETENTION_LEASE_TRACES',
    replayLabel: 'retention-lease',
    progress: true,
  },
  {
    id: 'seal',
    module: 'Seal',
    inputs: 'verification/seal',
    graphPath: 'verification/seal/graph.mjs',
    env: 'NOOSALT_SEAL_TRACES',
    replayLabel: 'seal',
    progress: true,
  },
  {
    id: 'resource-chain',
    module: 'ResourceChain',
    inputs: 'verification/seal',
    graphPath: 'verification/seal/chain-graph.mjs',
    env: 'NOOSALT_RESOURCE_CHAIN_TRACES',
    replayLabel: 'resource-chain',
    progress: true,
  },
  {
    id: 'resource-read',
    module: 'ResourceRead',
    inputs: 'verification/resource-read',
    graphPath: 'verification/resource-read/graph.mjs',
    env: 'NOOSALT_RESOURCE_READ_TRACES',
    replayLabel: 'resource-read',
    progress: true,
  },
  {
    id: 'signed-grants',
    module: 'SignedGrants',
    inputs: 'verification/signed-grants',
    graphPath: 'verification/signed-grants/graph.mjs',
    env: 'NOOSALT_SIGNED_GRANTS_TRACES',
    replayLabel: 'signed-grants',
    progress: true,
  },
  {
    id: 'unified-policy',
    module: 'UnifiedPolicy',
    inputs: 'verification/unified-policy',
    graphPath: 'verification/unified-policy/graph.mjs',
    env: 'NOOSALT_UNIFIED_POLICY_TRACES',
    replayLabel: 'unified-policy',
    progress: true,
  },
  {
    id: 'user-control',
    module: 'UserControl',
    inputs: 'verification/user-control',
    graphPath: 'verification/user-control/graph.mjs',
    env: 'NOOSALT_USER_CONTROL_TRACES',
    replayLabel: 'user-control',
    progress: true,
  },
  {
    id: 'user-control-round',
    module: 'UserControlRound',
    inputs: 'verification/user-control',
    graphPath: 'verification/user-control/round-graph.mjs',
    env: 'NOOSALT_USER_CONTROL_ROUND_TRACES',
    replayLabel: 'user-control-round',
    progress: true,
  },
  {
    id: 'web-storage',
    module: 'WebStorage',
    inputs: 'verification/web-storage',
    graphPath: 'verification/web-storage/graph.mjs',
    env: 'NOOSALT_WEB_STORAGE_TRACES',
    replayLabel: 'web-storage',
    progress: true,
  },
  {
    id: 'write-policy',
    module: 'WritePolicy',
    inputs: 'verification/write-policy',
    graphPath: 'verification/write-policy/graph.mjs',
    env: 'NOOSALT_WRITE_POLICY_TRACES',
    replayLabel: 'write-policy',
    progress: true,
  },
];

function checkAuthorityCoverage(traces) {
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
    assert(covered, `authority model lost required witness: ${name}`);
  }
}

function collectGraphTests() {
  const tests = [join(root, 'verification/mutation.test.mjs')];
  const base = join(root, 'verification');
  for (const entry of readdirSync(base, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name === 'static-lint' || entry.name === 'web-browser') continue;
    const sub = join(base, entry.name);
    for (const file of readdirSync(sub)) {
      if (file.endsWith('.test.mjs')) {
        tests.push(join(sub, file));
      }
    }
  }
  return tests.sort();
}

function parseCliArgs(argv) {
  let modelOnly = false;
  let noCache = process.env.NOOSALT_FORMAL_NO_CACHE === '1';
  let jobs = Math.max(1, Math.min(availableParallelism(), 12));
  let only = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--model-only') {
      modelOnly = true;
    } else if (arg === '--no-cache') {
      noCache = true;
    } else if (arg === '--jobs') {
      jobs = Number(argv[++i]);
      assert(Number.isInteger(jobs) && jobs >= 1, '--jobs requires a positive integer');
    } else if (arg === '--only') {
      only = new Set(String(argv[++i] ?? '').split(',').map((s) => s.trim()).filter(Boolean));
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  return { modelOnly, noCache, jobs, only };
}

function resolveToolSync(cmd, args) {
  const res = spawnSync(cmd, args, {
    cwd: root,
    env: { ...process.env, LC_ALL: 'C', NO_COLOR: '1' },
    encoding: 'utf8',
  });
  assert.ifError(res.error);
  assert.equal(res.status, 0, `${cmd} ${args.join(' ')} failed: ${res.stderr}`);
  return res.stdout.trim();
}

function runAsync(executable, args, { env = {} } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(executable, args, {
      cwd: root,
      env: { ...process.env, LC_ALL: 'C', CARGO_TERM_COLOR: 'never', NO_COLOR: '1', ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    child.stdout.on('data', (chunk) => { output += chunk.toString('utf8'); });
    child.stderr.on('data', (chunk) => { output += chunk.toString('utf8'); });
    child.on('error', rejectPromise);
    child.on('close', (status, signal) => resolvePromise({ status, signal, output }));
  });
}

function hashModelInputs(model, jarPath) {
  const h = createHash('sha256');
  h.update(CACHE_SCHEMA_VERSION);
  h.update('\0');
  h.update(jarPath);
  h.update('\0');
  const dir = join(root, model.inputs);
  for (const rel of [`${model.module}.tla`, `${model.module}.cfg`]) {
    h.update(rel);
    h.update('\0');
    h.update(readFileSync(join(dir, rel)));
    h.update('\0');
  }
  // Hash all .mjs graph/helper modules in the model directory (and shared graph-dot.mjs if present).
  const sharedHelper = join(root, 'verification/dot-graph.mjs');
  if (existsSync(sharedHelper)) {
    h.update('dot-graph.mjs\0');
    h.update(readFileSync(sharedHelper));
    h.update('\0');
  }
  for (const file of readdirSync(dir).sort()) {
    if (file.endsWith('.mjs') && !file.endsWith('.test.mjs') && !file.includes('mutation')) {
      h.update(file);
      h.update('\0');
      h.update(readFileSync(join(dir, file)));
      h.update('\0');
    }
  }
  return h.digest('hex').slice(0, 24);
}

async function runPool(items, concurrency, worker) {
  const results = new Array(items.length);
  let nextIndex = 0;
  let firstError = null;
  async function loop() {
    while (true) {
      if (firstError) return;
      const idx = nextIndex;
      nextIndex += 1;
      if (idx >= items.length) return;
      try {
        results[idx] = await worker(items[idx], idx);
      } catch (err) {
        if (!firstError) firstError = err;
        return;
      }
    }
  }
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, () => loop());
  await Promise.all(workers);
  if (firstError) throw firstError;
  return results;
}

async function verifySingleModel(model, { javaBin, jarPath, cacheDir, scratchRoot, noCache }) {
  const started = performance.now();
  const digest = hashModelInputs(model, jarPath);
  const cacheTracePath = join(cacheDir, `${model.id}-${digest}.tsv`);
  const cacheMetaPath = join(cacheDir, `${model.id}-${digest}.json`);

  if (!noCache && existsSync(cacheTracePath) && existsSync(cacheMetaPath)) {
    const meta = JSON.parse(readFileSync(cacheMetaPath, 'utf8'));
    if (meta.version === CACHE_SCHEMA_VERSION && meta.digest === digest && meta.model === model.module) {
      return {
        model,
        tracePath: cacheTracePath,
        states: meta.states,
        edges: meta.edges,
        traces: meta.traces,
        transitions: meta.transitions,
        controls: meta.controls,
        cached: true,
        elapsedMs: performance.now() - started,
      };
    }
  }

  const inputDir = join(root, model.inputs);
  const source = readFileSync(join(inputDir, `${model.module}.tla`), 'utf8');
  const config = readFileSync(join(inputDir, `${model.module}.cfg`), 'utf8');
  let controls = null;
  if (model.authorityControls) {
    controls = Number(config.match(/^CONSTANT MaxControls = (\d+)$/m)?.[1]);
    assert(Number.isInteger(controls) && controls >= 3 && controls < 53, 'invalid Authority MaxControls');
  }

  const workDir = join(scratchRoot, model.id);
  mkdirSync(workDir, { recursive: true });
  writeFileSync(join(workDir, `${model.module}.tla`), source);
  writeFileSync(join(workDir, `${model.module}.cfg`), config);

  const tlc = await runAsync(javaBin, [
    '-XX:+UseParallelGC',
    '-cp', jarPath,
    'tlc2.TLC',
    '-workers', '1',
    '-fp', '0',
    '-config', join(workDir, `${model.module}.cfg`),
    '-metadir', join(workDir, 'states'),
    '-dump', 'dot,actionlabels', join(workDir, 'graph.dot'),
    join(workDir, `${model.module}.tla`),
  ]);

  assert.equal(tlc.signal, null, `${model.module} TLC terminated by ${tlc.signal}`);
  if (tlc.status !== 0) {
    process.stderr.write(tlc.output);
    assert.fail(`${model.module} TLC failed (exit ${tlc.status})`);
  }
  assert.match(tlc.output, /Model checking completed\. No error has been found\./, `${model.module}: TLC reported errors`);
  if (model.progress) {
    assert.match(tlc.output, /Finished checking temporal properties/, `${model.module}: temporal properties not checked`);
  }
  const summary = [...tlc.output.matchAll(/([\d,]+) states generated, ([\d,]+) distinct states found, ([\d,]+) states left on queue\./g)].at(-1);
  assert(summary, `${model.module}: missing TLC state-space summary`);
  const toNum = (s) => Number(s.replaceAll(',', ''));
  assert.equal(toNum(summary[3]), 0, `${model.module}: incomplete TLC exploration`);

  const graphMod = await import(pathToFileURL(join(root, model.graphPath)).href);
  const graph = graphMod.parseGraph(readFileSync(join(workDir, 'graph.dot'), 'utf8'));
  assert.equal(graph.nodes.size, toNum(summary[2]), `${model.module}: incomplete TLC graph dump`);
  const roots = [...graph.nodes.values()].filter((n) => n.initial).length;
  assert.equal(graph.edges.length + roots, toNum(summary[1]), `${model.module}: incomplete TLC transition dump`);

  const traces = graphMod.replayTraces(graph);
  if (model.authorityControls) {
    checkAuthorityCoverage(traces);
  } else if (typeof graphMod.checkCoverage === 'function') {
    graphMod.checkCoverage(traces);
  }
  const encoded = graphMod.encodeTraces(traces);
  const transitions = traces.reduce((total, tr) => total + tr.length - 1, 0);

  writeFileSync(cacheTracePath, encoded);
  writeFileSync(cacheMetaPath, `${JSON.stringify({
    version: CACHE_SCHEMA_VERSION,
    digest,
    model: model.module,
    states: graph.nodes.size,
    edges: graph.edges.length,
    traces: traces.length,
    transitions,
    controls,
  }, null, 2)}\n`);

  return {
    model,
    tracePath: cacheTracePath,
    states: graph.nodes.size,
    edges: graph.edges.length,
    traces: traces.length,
    transitions,
    controls,
    cached: false,
    elapsedMs: performance.now() - started,
  };
}

async function main() {
  const totalStart = performance.now();
  const opts = parseCliArgs(process.argv.slice(2));
  const selected = opts.only
    ? MODELS.filter((m) => opts.only.has(m.id) || opts.only.has(m.module))
    : MODELS;
  assert(selected.length > 0, 'no formal models matched selection');

  // 1. Run all graph parser & mutation helper unit tests in one Node process.
  const tGraph = performance.now();
  const graphTests = collectGraphTests();
  const graphRes = await runAsync(process.execPath, ['--test', ...graphTests]);
  if (graphRes.status !== 0) {
    process.stderr.write(graphRes.output);
    assert.fail(`Graph parser unit tests failed (exit ${graphRes.status})`);
  }
  console.log(`[1/3] Graph parser tests (${graphTests.length} files): ok in ${((performance.now() - tGraph) / 1000).toFixed(2)}s`);

  // 2. Resolve TLA+ jar & Java once, then run all TLC models in parallel with SHA-256 caching.
  const tTlc = performance.now();
  const tlaDir = resolveToolSync('mise', ['where', 'http:tlaplus']);
  const jarPath = join(tlaDir, 'tla2tools.jar');
  const javaBin = resolveToolSync('mise', ['which', 'java']);
  const targetRoot = resolve(root, process.env.CARGO_TARGET_DIR ?? 'target');
  const cacheDir = join(targetRoot, 'formal-cache', CACHE_SCHEMA_VERSION);
  mkdirSync(cacheDir, { recursive: true });
  const scratchRoot = mkdtempSync(join(targetRoot, 'formal-run-'));

  let results;
  try {
    results = await runPool(selected, opts.jobs, (model) =>
      verifySingleModel(model, { javaBin, jarPath, cacheDir, scratchRoot, noCache: opts.noCache }),
    );
  } finally {
    if (process.env.NOOSALT_KEEP_FORMAL_ARTIFACTS !== '1') {
      rmSync(scratchRoot, { recursive: true, force: true });
    }
  }

  const cacheHits = results.filter((r) => r.cached).length;
  const totalStates = results.reduce((acc, r) => acc + r.states, 0);
  const totalEdges = results.reduce((acc, r) => acc + r.edges, 0);
  const totalTraces = results.reduce((acc, r) => acc + r.traces, 0);
  const totalSteps = results.reduce((acc, r) => acc + r.transitions, 0);
  console.log(
    `[2/3] TLC verification (${results.length} models, ${cacheHits} cached, jobs=${opts.jobs}): ` +
    `${totalStates.toLocaleString()} states, ${totalEdges.toLocaleString()} edges, ` +
    `${totalTraces.toLocaleString()} traces (${totalSteps.toLocaleString()} replay steps) ` +
    `in ${((performance.now() - tTlc) / 1000).toFixed(2)}s`,
  );

  if (opts.modelOnly) {
    console.log(`Formal models passed in ${((performance.now() - totalStart) / 1000).toFixed(2)}s (--model-only).`);
    return;
  }

  // 3. Execute ALL Rust trace replays in ONE batched cargo-nextest invocation (and SDK replay concurrently).
  // Partition CPU threads cleanly across nextest test slots and per-test trace workers to prevent oversubscription.
  const tReplay = performance.now();
  const cpus = Math.max(1, availableParallelism());
  const testSlots = Math.max(1, Math.min(4, cpus));
  const workersPerTest = Math.max(1, Math.floor(cpus / testSlots));
  const replayEnv = {
    CARGO_TARGET_DIR: targetRoot,
    NOOSALT_TRACE_REPLAY_WORKERS: String(workersPerTest),
  };
  for (const r of results) {
    replayEnv[r.model.env] = r.tracePath;
    if (r.controls !== null) {
      replayEnv.NOOSALT_AUTHORITY_CONTROLS = String(r.controls);
    }
  }

  const filterExpr = opts.only
    ? selected.map((m) => `test(/replays_tlc_${m.replayLabel.replaceAll('-', '_')}/)`).join(' | ')
    : 'test(/replays_tlc_/)';

  const rustPromise = runAsync('cargo', [
    'nextest', 'run',
    '--profile', 'formal',
    '--cargo-profile', 'formal',
    '--test-threads', String(testSlots),
    '--workspace', '--locked',
    '--run-ignored', 'ignored-only',
    '--success-output', 'immediate',
    '--color', 'never',
    '-E', filterExpr,
  ], { env: replayEnv });

  const pmResult = results.find((r) => r.model.sdkReplay);
  const sdkPromise = pmResult
    ? runAsync(process.execPath, [
      '--test',
      join(root, 'crates/sys-apps/frontend/packages/sdk/tests/process_manager_conformance.test.mjs'),
    ], { env: { NOOSALT_PROCESS_MANAGER_TRACES: pmResult.tracePath } })
    : Promise.resolve(null);

  const [rustRes, sdkRes] = await Promise.all([rustPromise, sdkPromise]);

  if (rustRes.status !== 0) {
    process.stderr.write(rustRes.output);
    assert.fail(`Batched Rust TLC trace replay failed (exit ${rustRes.status})`);
  }
  for (const r of results) {
    const needle = `Replayed ${r.traces} TLC traces and ${r.transitions} ${r.model.replayLabel} transitions`;
    if (!rustRes.output.includes(needle)) {
      process.stderr.write(rustRes.output);
      assert.fail(`Missing exact Rust replay confirmation for ${r.model.module}: expected "${needle}"`);
    }
  }
  if (pmResult && sdkRes) {
    if (sdkRes.status !== 0) {
      process.stderr.write(sdkRes.output);
      assert.fail(`SDK process-manager conformance replay failed (exit ${sdkRes.status})`);
    }
    const sdkNeedle = `Replayed ${pmResult.traces} TLC traces and ${pmResult.transitions} SDK process-manager transitions`;
    assert(sdkRes.output.includes(sdkNeedle), `Missing SDK replay confirmation: expected "${sdkNeedle}"`);
  }

  console.log(
    `[3/3] Batched Rust + SDK trace conformance (${results.length} Rust + ${pmResult ? 1 : 0} SDK replays): ` +
    `ok in ${((performance.now() - tReplay) / 1000).toFixed(2)}s`,
  );
  console.log(`All ${results.length} formal models + conformance replays passed in ${((performance.now() - totalStart) / 1000).toFixed(2)}s.`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
