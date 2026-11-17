import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Custody-service', artifactDirectory: 'target/formal-custody-service',
  graphTests: ['verification/custody-service/graph.test.mjs'],
  models: [{
    module: 'CustodyService', name: 'tlc', inputs: 'verification/custody-service',
    graph, mutations: modelMutations,
    dimensions: { scenarios: 2, targets: 1, objects: 2, losses: 1, recoveries: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 8, actions: graph.actions,
    package: 'resource-service', test: 'custody_service_conformance',
    function: 'replays_tlc_custody_service_graph',
    env: 'NOOSALT_CUSTODY_SERVICE_TRACES', replayLabel: 'custody-service',
    cargoLog: 'rust-conformance',
  }],
});
