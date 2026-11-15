import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Replica-demand', artifactDirectory: 'target/formal-replica-demand',
  graphTests: ['verification/replica-demand/graph.test.mjs'],
  models: [{ module: 'ReplicaDemand', name: 'tlc', inputs: 'verification/replica-demand',
    graph, mutations: modelMutations, dimensions: { consumers: 2, objects: 1, recoveries: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 4, actions: graph.actions,
    success: (result) => result >= 1 && result <= 3,
    package: 'resource-service', test: 'replication', function: 'fetch::demands::conformance::replays_tlc_replica_demand_graph',
    env: 'NOOSALT_REPLICA_DEMAND_TRACES', replayLabel: 'replica-demand', cargoLog: 'rust-conformance' }],
});
