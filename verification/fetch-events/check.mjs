import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';
import * as driverGraph from './driver-graph.mjs';
import { modelMutations as driverMutations } from './driver-mutations.mjs';

checkModels({
  label: 'Fetch-events', artifactDirectory: 'target/formal-fetch-events',
  graphTests: ['verification/fetch-events/graph.test.mjs', 'verification/fetch-events/driver-graph.test.mjs'],
  models: [{ module: 'FetchEvents', name: 'tlc', inputs: 'verification/fetch-events',
    graph, mutations: modelMutations, progress: false, dimensions: { wishes: 1, sources: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 3, actions: graph.actions,
    package: 'peer-transport', test: 'body',
    function: 'fetch::intents::metadata::events::replays_tlc_fetch_events_graph',
    env: 'NOOSALT_FETCH_EVENTS_TRACES', replayLabel: 'fetch-events', cargoLog: 'rust-conformance' },
    { module: 'FetchDriver', name: 'driver-tlc', inputs: 'verification/fetch-events',
      graph: driverGraph, mutations: driverMutations, dimensions: { wishes: 2, sources: 1 },
      trace: 'driver-traces.tsv', report: 'driver-coverage.json', resultIndex: 4, actions: driverGraph.actions,
      package: 'peer-transport', test: 'body', progress: false,
      function: 'fetch::intents::metadata::events::driver::replays_tlc_fetch_driver_graph',
      env: 'NOOSALT_FETCH_DRIVER_TRACES', replayLabel: 'fetch-driver', cargoLog: 'driver-rust-conformance' }],
});
