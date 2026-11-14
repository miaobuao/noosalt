import assert from 'node:assert/strict';
import { parseGraph as parseAuthorityGraph, encodeTraces } from '../authority/graph.mjs';

export { encodeTraces };
export const scenarioCount = 7;

export function parseGraph(text) {
  const actions = new Map(['Observe', 'Prove', 'Authenticate', 'Retain', 'Plan', 'Finish',
    'ValidateResource', 'CheckResourceEvidence']
    .map((name, index) => [name, index + 1]));
  const labels = [];
  // Reuse the strict pinned DOT parser; only this model's named action labels
  // differ. Check each label against the emitted action tuple as well.
  const normalized = text.split('\n').map((line) => {
    const edge = line.trim().match(/^(-?\d+) -> (-?\d+) \[label="([A-Za-z]+)",color="black",fontcolor="black"\];$/);
    if (!edge) return line;
    assert(actions.has(edge[3]), `unknown seal action label: ${edge[3]}`);
    labels.push([edge[2], actions.get(edge[3])]);
    return line.replace(`label="${edge[3]}"`, 'label="Next"');
  }).join('\n');
  const graph = parseAuthorityGraph(normalized);
  for (const [to, action] of labels) {
    assert.equal(graph.nodes.get(to).event[0], action, 'seal label/action mismatch');
  }
  return graph;
}

export function replayTraces({ nodes, edges }) {
  const outgoing = new Map([...nodes.keys()].map((id) => [id, []]));
  for (const [from, to] of edges) outgoing.get(from).push(to);
  const roots = [...nodes].filter(([, node]) => node.initial).map(([id]) => id);
  assert.deepEqual(roots.map((id) => nodes.get(id).event).sort((a, b) => a[1] - b[1]),
    Array.from({ length: scenarioCount }, (_, scenario) => [0, scenario, 0, 0]));
  for (const node of nodes.values()) {
    assert(node.event[0] >= 0 && node.event[0] <= 8, 'unknown seal action');
    assert.deepEqual(node.event.slice(2), [0, 0], 'unknown seal action payload');
    assert.equal(node.initial, node.event[0] === 0, 'invalid initial action');
  }
  const previous = new Map(roots.map((id) => [id, null]));
  const queue = [...roots];
  for (let index = 0; index < queue.length; index += 1) {
    const from = queue[index];
    for (const to of outgoing.get(from)) {
      if (!previous.has(to)) {
        previous.set(to, from);
        queue.push(to);
      }
    }
  }
  assert.equal(previous.size, nodes.size, 'unreachable dumped seal states');
  function path(id) {
    const result = [];
    for (let cursor = id; cursor !== null; cursor = previous.get(cursor)) {
      result.push(nodes.get(cursor));
    }
    return result.reverse();
  }
  return [...roots.map(path), ...edges.map(([from, to]) => [...path(from), nodes.get(to)])];
}

export function checkCoverage(traces) {
  const needed = [7, 7, 1, 7, 13, 7, 5];
  const deliveries = [[0, 1, 2], [0, 1, 2], [0], [0, 1, 2], [0, 2, 3], [1, 2], [2]];
  const transitions = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index], to,
  })));
  function witness(predicate) { return transitions.some(predicate); }
  const exactFinishRejected = (scenario) => witness(({ scenario: s, from, to }) =>
    s === scenario && to.event.join(',') === '6,0,0,0' &&
    to.observation[8] === 0 && from.observation[2] === needed[scenario]);
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    allActionsPerScenario: deliveries.every((facts, scenario) =>
      [[1, [0]], [2, [0, 1]], [3, [0, 1, 2]], [4, facts], [5, [0, 1, 2]], [6, [0, 1, 2]],
        [7, [0, 1]], [8, [0, 1]]]
        .every(([action, args]) => args.every((arg) => witness(({ scenario: s, to }) =>
          s === scenario && to.event[0] === action && to.event[1] === arg)))),
    proofWithoutMetadata: witness(({ from, to }) => to.event[0] === 2 &&
      from.observation[2] === 0 && to.observation[3] === 0),
    authenticatedWithoutMetadata: witness(({ from, to }) => to.event.join(',') === '3,0,0,0' &&
      to.observation[1] === 1 && from.observation[2] === 0 && to.observation[3] === 0),
    missingMetadata: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 0 && to.event[0] === 6 && to.event[1] === 0 && to.observation[8] === 0),
    oneResourceCannotFinishDomain: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 3 && to.event.join(',') === '6,0,0,0' && to.observation[8] === 0),
    resourceSubstitution: exactFinishRejected(1),
    duplicatePartition: exactFinishRejected(2),
    causalGap: exactFinishRejected(3),
    conflictingGenesis: exactFinishRejected(4),
    publicMatchStillInvalid: witness(({ scenario, from, to }) => [3, 4].includes(scenario) &&
      from.observation[1] === 1 && from.observation[2] === needed[scenario] &&
      to.event.join(',') === '6,0,0,0' && to.observation[8] === 0),
    duplicateOriginalsRejected: witness(({ to }) => to.event.join(',') === '3,2,0,0' && to.observation[8] === 0),
    planDoesNotComplete: witness(({ from, to }) => from.observation[3] === 0 &&
      to.event.join(',') === '5,0,0,0' && to.observation[8] === 1 && to.observation[3] === 0),
    directCandidateCompletion: witness(({ from, to }) => from.observation[1] === 0 &&
      from.observation[3] === 0 && to.event.join(',') === '6,0,0,0' && to.observation[3] === 1),
    fullNonemptyCompletion: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[3] === 0 && to.event.join(',') === '6,0,0,0' && to.observation[4] === 7),
    incrementalBasis: witness(({ scenario, from, to }) => scenario === 5 &&
      from.observation[4] === 1 && to.event.join(',') === '6,0,0,0' && to.observation[4] === 7),
    rejectedNonemptySubset: witness(({ from, to }) => from.observation[3] === 0 &&
      to.event.join(',') === '6,1,0,0' && to.observation[8] === 0),
    rejectedWrongDomain: witness(({ from, to }) => from.observation[3] === 0 &&
      to.event.join(',') === '6,2,0,0' && to.observation[8] === 0),
    successfulRetry: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '6,0,0,0' && to.observation[8] === 1 &&
      to.observation[4] === from.observation[4] && to.observation[7] === from.observation[7]),
    completedWrongCandidateIsNoop: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '6,2,0,0' && to.observation[8] === 1 &&
      to.observation[4] === from.observation[4] && to.observation[7] === from.observation[7]),
    completedEvidenceIsEmpty: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '3,1,0,0' && to.observation[8] === 1),
    resourceEvidenceBeforeMetadata: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 0 && to.event.join(',') === '8,0,0,0' && to.observation[8] === 1),
    resourceEvidenceRejectsMispartition: witness(({ scenario, from, to }) => scenario === 1 &&
      from.observation[2] === 0 && to.event.join(',') === '8,0,0,0' && to.observation[8] === 0),
    resourceEvidenceDoesNotValidateMetadata: witness(({ scenario, from, to }) => scenario === 3 &&
      from.observation[2] === 7 && to.event.join(',') === '8,0,0,0' && to.observation[8] === 1 &&
      to.observation[9] === 0),
    localMetadataMissing: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 0 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    localSuccessWithOtherMetadataMissing: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 3 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 1 &&
      to.observation[3] === 0 && to.observation[4] === 0 && to.observation[6] === 0 &&
      to.observation[9] === 0),
    localResourceSubstitution: witness(({ scenario, from, to }) => scenario === 1 &&
      from.observation[2] === 7 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    localSuccessWithOtherLeafInvalid: witness(({ scenario, from, to }) => scenario === 2 &&
      from.observation[2] === 1 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 1 &&
      to.observation[9] === 0),
    localDuplicateMispartitionRejected: witness(({ scenario, from, to }) => scenario === 2 &&
      from.observation[2] === 1 && to.event.join(',') === '7,1,0,0' && to.observation[8] === 0),
    localCausalGap: witness(({ scenario, from, to }) => scenario === 3 &&
      from.observation[2] === 7 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    localGenesisConflict: witness(({ scenario, from, to }) => scenario === 4 &&
      from.observation[2] === 13 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    localConfirmedParentMayBeOmitted: witness(({ scenario, from, to }) => scenario === 5 &&
      from.observation[2] === 3 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 1 &&
      to.observation[4] === 1 && to.observation[9] === 0),
    absencePreservesConfirmedBasis: witness(({ scenario, from, to }) => scenario === 6 &&
      from.observation[2] === 1 && from.observation[4] === 1 &&
      to.event.join(',') === '7,0,0,0' && to.observation[8] === 1 && to.observation[4] === 1 &&
      to.observation[3] === 0 && to.observation[6] === 0),
    fullPlanAfterLocalValidation: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[3] === 0 && from.observation[2] === 7 &&
      to.event.join(',') === '7,1,0,0' && to.observation[8] === 1 && to.observation[9] === 1),
    completedLocalValidationRejected: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    completedResourceEvidenceRejected: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '8,0,0,0' && to.observation[8] === 0),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required seal witness: ${name}`);
  }
  return coverage;
}
