import { checkModels } from '../model-check.mjs';
import * as sealGraph from './graph.mjs';
import * as chainGraph from './chain-graph.mjs';
import { modelMutations as chainMutations } from './chain-mutations.mjs';
import { modelMutations } from './mutations.mjs';
import * as readGraph from '../resource-read/graph.mjs';
import { modelMutations as readMutations } from '../resource-read/mutations.mjs';

checkModels({
  label: 'Seal, resource-chain and resource-read', artifactDirectory: 'target/formal-seal',
  graphTests: ['verification/seal/graph.test.mjs', 'verification/seal/chain-graph.test.mjs',
    'verification/resource-read/graph.test.mjs'],
  models: [
    { module: 'Seal', name: 'tlc', inputs: 'verification/seal',
      graph: sealGraph, mutations: modelMutations, dimensions: { resources: 2, facts: 4 },
      trace: 'traces.tsv', report: 'coverage.json', resultIndex: 8,
      actions: ['initial', 'observe', 'prove', 'authenticate', 'retain', 'plan', 'finish',
        'validate-resource', 'check-resource-evidence'],
      test: 'conformance', function: 'seal_conformance::replays_tlc_seal_graph', env: 'NOOSALT_SEAL_TRACES',
      replayLabel: 'seal', cargoLog: 'rust-conformance' },
    { module: 'ResourceChain', name: 'resource-chain-tlc', inputs: 'verification/seal',
      graph: chainGraph, mutations: chainMutations, dimensions: { resources: 2, facts: 4 },
      trace: 'resource-chain-traces.tsv', report: 'resource-chain-coverage.json', resultIndex: 7,
      actions: chainGraph.actions, test: 'conformance',
      function: 'resource_seal_chain_conformance::replays_tlc_resource_chain_graph', env: 'NOOSALT_RESOURCE_CHAIN_TRACES',
      replayLabel: 'resource-chain', cargoLog: 'resource-chain-rust-conformance' },
    { module: 'ResourceRead', name: 'resource-read-tlc', inputs: 'verification/resource-read',
      graph: readGraph, mutations: readMutations, dimensions: { resources: 2, facts: 5 },
      trace: 'resource-read-traces.tsv', report: 'resource-read-coverage.json', resultIndex: 8,
      success: (result) => result === 1 || result === 3,
      actions: readGraph.actions, test: 'conformance',
      function: 'resource_read_conformance::replays_tlc_resource_read_graph', env: 'NOOSALT_RESOURCE_READ_TRACES',
      replayLabel: 'resource-read', cargoLog: 'resource-read-rust-conformance' },
  ],
});
