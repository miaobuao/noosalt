import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'User-control intake', artifactDirectory: 'target/formal-user-control',
  graphTests: ['verification/user-control/graph.test.mjs'],
  models: [{
    module: 'UserControl', name: 'tlc', inputs: 'verification/user-control',
    graph, mutations: modelMutations, dimensions: { exactUpdates: 1, participants: 2 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 8, actions: graph.actions,
    package: 'resource-service', test: 'replication',
    function: 'control_evidence::conformance::replays_tlc_user_control_graph',
    env: 'NOOSALT_USER_CONTROL_TRACES', replayLabel: 'user-control', cargoLog: 'rust-conformance',
  }],
});
