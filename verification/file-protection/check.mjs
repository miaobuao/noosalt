import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'File-protection', artifactDirectory: 'target/formal-file-protection',
  graphTests: ['verification/file-protection/graph.test.mjs'],
  models: [{
    module: 'FileProtection', name: 'tlc', inputs: 'verification/file-protection',
    graph, mutations: modelMutations,
    dimensions: { scenarios: 3, targets: 1, stores: 2, checkSteps: 3, recoveries: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 9, actions: graph.actions,
    package: 'peer-workflows', test: 'conformance',
    function: 'file_protection_conformance::replays_tlc_file_protection_graph',
    env: 'NOOSALT_FILE_PROTECTION_TRACES', replayLabel: 'file-protection',
    cargoLog: 'rust-conformance',
  }],
});
