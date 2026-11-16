import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';
import * as sourceGraph from './source-graph.mjs';
import { sourceMutations } from './source-mutations.mjs';

checkModels({
  label: 'Replica-body', artifactDirectory: 'target/formal-replica-body',
  graphTests: ['verification/replica-body/graph.test.mjs', 'verification/replica-body/source-graph.test.mjs'],
  models: [{ module: 'ReplicaBody', name: 'tlc', inputs: 'verification/replica-body',
    graph, mutations: modelMutations, dimensions: { resources: 1, objects: 5, selectedObjects: 3, interruptions: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 8, actions: graph.actions,
    success: (result) => result >= 1 && result <= 5,
    package: 'resource-service', test: 'replication', function: 'fetch::conformance::replays_tlc_replica_body_graph',
    env: 'NOOSALT_REPLICA_BODY_TRACES', replayLabel: 'replica-body', cargoLog: 'rust-conformance' },
  { module: 'ReplicaSource', name: 'source-tlc', inputs: 'verification/replica-body',
    graph: sourceGraph, mutations: sourceMutations,
    dimensions: { resources: 1, maximumSelectedContexts: 5, workloads: 6, closingCallbacks: 1 },
    trace: 'source-traces.tsv', report: 'source-coverage.json', resultIndex: 3, actions: sourceGraph.actions,
    success: (result) => result >= 1 && result <= 3,
    package: 'resource-service', test: 'replication', function: 'fetch::source_conformance::replays_tlc_replica_source_graph',
    env: 'NOOSALT_REPLICA_SOURCE_TRACES', replayLabel: 'replica-source', cargoLog: 'source-rust-conformance' }],
});
