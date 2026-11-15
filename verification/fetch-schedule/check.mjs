import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Fetch-schedule', artifactDirectory: 'target/formal-fetch-schedule',
  graphTests: ['verification/fetch-schedule/graph.test.mjs'],
  models: [{ module: 'FetchSchedule', name: 'tlc', inputs: 'verification/fetch-schedule',
    graph, mutations: modelMutations, dimensions: { wishes: 3, subjects: 1, recoveries: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 5, actions: graph.actions,
    package: 'resource-service', test: 'replication', function: 'fetch::intents::schedule::conformance::replays_tlc_fetch_schedule_graph',
    env: 'NOOSALT_FETCH_SCHEDULE_TRACES', replayLabel: 'fetch-schedule', cargoLog: 'rust-conformance' }],
});
