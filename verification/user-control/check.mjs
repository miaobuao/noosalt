import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';
import * as roundGraph from './round-graph.mjs';
import { modelMutations as roundMutations } from './round-mutations.mjs';

checkModels({
  label: 'User-control intake', artifactDirectory: 'target/formal-user-control',
  graphTests: ['verification/user-control/graph.test.mjs', 'verification/user-control/round-graph.test.mjs'],
  models: [
    {
      module: 'UserControl', name: 'tlc', inputs: 'verification/user-control',
      graph, mutations: modelMutations, dimensions: { exactUpdates: 1, participants: 2 },
      trace: 'traces.tsv', report: 'coverage.json', resultIndex: 8, actions: graph.actions,
      package: 'resource-service', test: 'replication',
      function: 'control_evidence::conformance::replays_tlc_user_control_graph',
      env: 'NOOSALT_USER_CONTROL_TRACES', replayLabel: 'user-control', cargoLog: 'rust-conformance',
    },
    {
      module: 'UserControlRound', name: 'round-tlc', inputs: 'verification/user-control',
      graph: roundGraph, mutations: roundMutations, dimensions: { maxNodes: 4, scenarios: 6 },
      trace: 'round-traces.tsv', report: 'round-coverage.json', resultIndex: 8,
      success: (result) => [1, 2, 3, 4, 12].includes(result),
      actions: roundGraph.actions,
      package: 'resource-service', test: 'replication',
      function: 'control_evidence::round_conformance::replays_tlc_user_control_round_graph',
      env: 'NOOSALT_USER_CONTROL_ROUND_TRACES', replayLabel: 'user-control-round',
      cargoLog: 'round-rust-conformance',
    },
  ],
});
