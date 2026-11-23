import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Recovery-session', artifactDirectory: 'target/formal-recovery-session',
  graphTests: ['verification/recovery-session/graph.test.mjs'],
  models: [{
    module: 'RecoverySession', name: 'tlc', inputs: 'verification/recovery-session',
    graph, mutations: modelMutations, dimensions: { users: 1, attempts: 1, scenarios: 2 },
    trace: 'traces.tsv', report: 'coverage.json', resultIndex: 7, actions: graph.actions,
    test: 'conformance', function: 'recovery_session_conformance::replays_tlc_recovery_session_graph',
    env: 'NOOSALT_RECOVERY_SESSION_TRACES', replayLabel: 'recovery-session', cargoLog: 'rust-conformance',
  }],
});
