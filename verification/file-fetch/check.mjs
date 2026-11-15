import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'File-fetch', artifactDirectory: 'target/formal-file-fetch',
  graphTests: ['verification/file-fetch/graph.test.mjs'],
  models: [{ module: 'FileFetch', name: 'tlc', inputs: 'verification/file-fetch', progress: false,
    graph, mutations: modelMutations, dimensions: { wishes: 1, rounds: 1, selections: 2, recoveries: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 5, actions: graph.actions,
    package: 'resource-service', test: 'replication', function: 'fetch::intents::conformance::replays_tlc_file_fetch_graph',
    env: 'NOOSALT_FILE_FETCH_TRACES', replayLabel: 'file-fetch', cargoLog: 'rust-conformance' }],
});
