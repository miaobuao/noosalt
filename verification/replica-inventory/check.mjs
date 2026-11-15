import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Replica-inventory', artifactDirectory: 'target/formal-replica-inventory',
  graphTests: ['verification/replica-inventory/graph.test.mjs'],
  models: [{ module: 'ReplicaInventory', name: 'tlc', inputs: 'verification/replica-inventory',
    graph, mutations: modelMutations, dimensions: { resources: 1, remoteFacts: 4, localExtraFacts: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 8, actions: graph.actions,
    success: (result) => result >= 1 && result <= 6 || result === 8,
    package: 'resource-service', test: 'replication', function: 'inventory_conformance::replays_tlc_replica_inventory_graph',
    env: 'NOOSALT_REPLICA_INVENTORY_TRACES', replayLabel: 'replica-inventory', cargoLog: 'rust-conformance' }],
});
