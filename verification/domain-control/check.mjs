import { checkModels } from '../model-check.mjs';
import * as graph from './graph.mjs';
import { modelMutations } from './mutations.mjs';

checkModels({
  label: 'Domain-control output',
  artifactDirectory: 'target/formal-domain-control',
  graphTests: ['verification/domain-control/graph.test.mjs'],
  models: [{
    module: 'DomainControl',
    name: 'tlc',
    inputs: 'verification/domain-control',
    graph,
    mutations: modelMutations,
    dimensions: { scenarios: 3, maxDisturbanceBranches: 8 },
    trace: 'traces.tsv',
    report: 'coverage.json',
    resultIndex: 9,
    actions: graph.actions,
    package: 'resource-service',
    test: 'replication',
    function: 'control_evidence::domain_conformance::replays_tlc_domain_control_graph',
    env: 'NOOSALT_DOMAIN_CONTROL_TRACES',
    replayLabel: 'domain-control',
    cargoLog: 'rust-conformance',
  }],
});
