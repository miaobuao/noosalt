import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 1;
export const actions = ['initial', 'request', 'select', 'cancel', 'acquire', 'recover'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Request', 'Select', 'Cancel', 'Acquire', 'Recover'], 'fetch-schedule', 8);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, task, extra, other]) => {
    assert(action >= 0 && action < actions.length, 'unknown fetch-schedule action');
    assert(task >= 0 && task < ([1, 3, 4].includes(action) ? 3 : 1), 'unknown fetch-schedule task');
    assert(extra === 0 && other === 0, 'unknown fetch-schedule payload');
  }, 'fetch-schedule');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, i) => ({ from: trace[i], to })));
  const witness = (action, predicate) => edges.some(({ from, to }) => to.event[0] === action && predicate(from, to));
  const coverage = {
    emptySelection: witness(2, (_, to) => to.observation[3] === 0 && to.observation[6] === -1),
    allTasksSelected: [0, 1, 2].every((task) => witness(2, (_, to) => to.observation[6] === task)),
    fullQueueRotates: witness(2, (from, to) => from.event[0] === 2 && from.observation[3] === 3 && from.observation[6] !== to.observation[6]),
    arrivalAfterRotation: witness(1, (from, to) => from.event[0] === 2 && from.observation[3] === 2 && to.observation[3] === 3),
    pendingRetryDoesNotCommit: witness(1, (from, to) => from.observation[to.event[1]] === 1 && from.observation[4] === to.observation[4]),
    cancellationRemovesOne: witness(3, (from, to) => from.observation[3] === 3 && to.observation[3] === 2),
    acquisitionRemovesOne: witness(4, (from, to) => from.observation[3] === 3 && to.observation[3] === 2),
    unknownCancellationRejected: witness(3, (_, to) => to.observation[5] === 0),
    terminalRetriesStayTerminal: [2, 3].every((phase) => witness(1, (from, to) => from.observation[to.event[1]] === phase && to.observation[to.event[1]] === phase)),
    recoveryAfterRotation: witness(5, (from, to) => from.event[0] === 2 && from.observation[3] === 3 && to.observation[7] === 1),
    recoveryWithTerminalAndPending: witness(5, (from) => from.observation[3] === 2 && from.observation.slice(0, 3).some((phase) => phase > 1)),
  };
  for (const [name, covered] of Object.entries(coverage)) assert(covered, `model lost required fetch-schedule witness: ${name}`);
  return coverage;
}
