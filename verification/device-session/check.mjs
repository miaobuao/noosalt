import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Device-session', artifactDirectory: 'target/formal-device-session',
  graphTests: ['verification/device-session/graph.test.mjs'],
  models: [{ module: 'DeviceSession', name: 'tlc', inputs: 'verification/device-session',
    graph, mutations: modelMutations, dimensions: { participants: 2, attempts: 2 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 8, actions: graph.actions,
    test: 'conformance', function: 'device_session_conformance::replays_tlc_device_session_graph', env: 'NOOSALT_DEVICE_SESSION_TRACES',
    replayLabel: 'device-session', cargoLog: 'rust-conformance' }],
});
