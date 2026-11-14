import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Replica-metadata', artifactDirectory: 'target/formal-replica-metadata',
  graphTests: ['verification/replica-metadata/graph.test.mjs'],
  models: [{ module: 'ReplicaMetadata', name: 'tlc', inputs: 'verification/replica-metadata',
    graph, mutations: modelMutations, dimensions: { resources: 1, facts: 3, interruptions: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 8, actions: graph.actions,
    success: (result) => result >= 1 && result <= 5,
    package: 'resource-service', test: 'replication', function: 'conformance::replays_tlc_replica_metadata_graph',
    env: 'NOOSALT_REPLICA_METADATA_TRACES', replayLabel: 'replica-metadata', cargoLog: 'rust-conformance' }],
});
