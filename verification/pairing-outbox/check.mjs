import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Pairing-outbox', artifactDirectory: 'target/formal-pairing-outbox',
  graphTests: ['verification/pairing-outbox/graph.test.mjs'],
  models: [{
    module: 'PairingOutbox', name: 'tlc', inputs: 'verification/pairing-outbox',
    graph, mutations: modelMutations,
    dimensions: { scenarios: 2, approvals: 2, hostAdvances: 2, outboxPhases: 5 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 11, actions: graph.actions,
    package: 'peer-workflows', test: 'conformance',
    function: 'pairing_outbox_conformance::replays_tlc_pairing_outbox_graph',
    env: 'NOOSALT_PAIRING_OUTBOX_TRACES', replayLabel: 'pairing-outbox',
    cargoLog: 'rust-conformance',
  }],
});
