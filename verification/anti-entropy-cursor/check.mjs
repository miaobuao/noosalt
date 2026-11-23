import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Anti-entropy-cursor', artifactDirectory: 'target/formal-anti-entropy-cursor',
  graphTests: ['verification/anti-entropy-cursor/graph.test.mjs'],
  models: [{
    module: 'AntiEntropyCursor', name: 'tlc', inputs: 'verification/anti-entropy-cursor',
    graph, mutations: modelMutations,
    dimensions: { scenarios: 2, capacity: 2, peers: 2, maxEpoch: 3 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 11, actions: graph.actions,
    package: 'peer-runtime', test: 'conformance',
    function: 'cursor_conformance::replays_tlc_anti_entropy_cursor_graph',
    env: 'NOOSALT_ANTI_ENTROPY_CURSOR_TRACES', replayLabel: 'anti-entropy-cursor',
    cargoLog: 'rust-conformance',
  }],
});
