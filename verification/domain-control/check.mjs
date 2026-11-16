import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';
import * as participantGraph from './participant-graph.mjs';
import { modelMutations as participantMutations } from './participant-mutations.mjs';
import * as roundGraph from './round-graph.mjs';
import { modelMutations as roundMutations } from './round-mutations.mjs';

checkModels({
  label: 'Domain-control and participant user-control',
  artifactDirectory: 'target/formal-domain-control',
  graphTests: [
    'verification/domain-control/graph.test.mjs',
    'verification/domain-control/participant-graph.test.mjs',
    'verification/domain-control/round-graph.test.mjs',
  ],
  models: [
    {
      module: 'DomainControl',
      name: 'tlc',
      inputs: 'verification/domain-control',
      graph,
      mutations: modelMutations,
      dimensions: { scenarios: 3, maxDisturbanceBranches: 8 },
      trace: 'traces.tsv',
      report: 'coverage.json',
      resultIndex: 9,
      actions: graph.actions,
      package: 'resource-service',
      test: 'replication',
      function: 'control_evidence::domain_conformance::replays_tlc_domain_control_graph',
      env: 'NOOSALT_DOMAIN_CONTROL_TRACES',
      replayLabel: 'domain-control',
      cargoLog: 'rust-conformance',
    },
    {
      module: 'DomainUserControl',
      name: 'participant-tlc',
      inputs: 'verification/domain-control',
      graph: participantGraph,
      mutations: participantMutations,
      dimensions: { scenarios: 4, maxParticipants: 4 },
      trace: 'participant-traces.tsv',
      report: 'participant-coverage.json',
      resultIndex: 9,
      success: (result) => [1, 2].includes(result),
      actions: participantGraph.actions,
      package: 'resource-service',
      test: 'replication',
      function: 'control_evidence::domain_user_conformance::replays_tlc_domain_user_control_graph',
      env: 'NOOSALT_DOMAIN_USER_CONTROL_TRACES',
      replayLabel: 'domain-user-control',
      cargoLog: 'participant-rust-conformance',
    },
    {
      module: 'DomainControlRound',
      name: 'round-tlc',
      inputs: 'verification/domain-control',
      graph: roundGraph,
      mutations: roundMutations,
      dimensions: { scenarios: 4, maxNodes: 5 },
      trace: 'round-traces.tsv',
      report: 'round-coverage.json',
      resultIndex: 8,
      success: (result) => [1, 2, 3, 4, 6, 7, 12].includes(result),
      actions: roundGraph.actions,
      package: 'resource-service',
      test: 'replication',
      function: 'control_evidence::domain_round_conformance::replays_tlc_domain_control_round_graph',
      env: 'NOOSALT_DOMAIN_CONTROL_ROUND_TRACES',
      replayLabel: 'domain-control-round',
      cargoLog: 'round-rust-conformance',
    },
  ],
});
