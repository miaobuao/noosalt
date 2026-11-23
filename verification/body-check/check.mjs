import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Body-check', artifactDirectory: 'target/formal-body-check',
  graphTests: ['verification/body-check/graph.test.mjs'],
  models: [{ module: 'BodyCheck', name: 'tlc', inputs: 'verification/body-check',
    graph, mutations: modelMutations, dimensions: { scenarios: 4, checks: 1, objects: 2, recoveries: 1 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 3, actions: graph.actions,
    package: 'peer-workflows', test: 'conformance', function: 'body_check_conformance::replays_tlc_body_check_graph',
    env: 'NOOSALT_BODY_CHECK_TRACES', replayLabel: 'body-check', cargoLog: 'rust-conformance' }],
});
