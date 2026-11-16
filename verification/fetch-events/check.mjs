import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Fetch-events', artifactDirectory: 'target/formal-fetch-events',
  graphTests: ['verification/fetch-events/graph.test.mjs'],
  models: [{ module: 'FetchEvents', name: 'tlc', inputs: 'verification/fetch-events',
    graph, mutations: modelMutations, progress: false, dimensions: { wishes: 1, sources: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 3, actions: graph.actions,
    package: 'resource-iroh', test: 'body',
    function: 'fetch::intents::metadata::events::replays_tlc_fetch_events_graph',
    env: 'NOOSALT_FETCH_EVENTS_TRACES', replayLabel: 'fetch-events', cargoLog: 'rust-conformance' }],
});
