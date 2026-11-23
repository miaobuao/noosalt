import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Retention-lease', artifactDirectory: 'target/formal-retention-lease',
  graphTests: ['verification/retention-lease/graph.test.mjs'],
  models: [{ module: 'RetentionLease', name: 'tlc', inputs: 'verification/retention-lease',
    graph, mutations: modelMutations, dimensions: { objects: 2, readers: 3, recoveries: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 6, actions: graph.actions,
    test: 'conformance', function: 'retention_lease_conformance::replays_tlc_retention_lease_graph',
    env: 'NOOSALT_RETENTION_LEASE_TRACES', replayLabel: 'retention-lease', cargoLog: 'rust-conformance' }],
});
