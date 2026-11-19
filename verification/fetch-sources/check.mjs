import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Fetch-sources', artifactDirectory: 'target/formal-fetch-sources',
  graphTests: ['verification/fetch-sources/graph.test.mjs'],
  models: [{ module: 'FetchSources', name: 'tlc', inputs: 'verification/fetch-sources',
    graph, mutations: modelMutations, dimensions: { wishes: 2, sources: 2 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 4, actions: graph.actions,
    package: 'peer-transport', test: 'body',
    function: 'fetch::intents::sources::conformance::replays_tlc_fetch_sources_graph',
    env: 'NOOSALT_FETCH_SOURCES_TRACES', replayLabel: 'fetch-sources', cargoLog: 'rust-conformance' }],
});
