import assert from 'node:assert/strict';
import { parseGraph as parseAuthorityGraph } from '../authority/graph.mjs';

export { encodeTraces } from '../authority/graph.mjs';

export function parseActionGraph(text, names, scope, observationFields = 11) {
  const actions = new Map(names.map((name, index) => [name, index + 1]));
  const labels = [];
  // Preserve the pinned strict DOT parser and bind each named action to the
  // actual target event, rather than silently normalizing unknown labels.
  const normalized = text.split('\n').map((line) => {
    const edge = line.trim().match(/^(-?\d+) -> (-?\d+) \[label="([A-Za-z]+)",color="black",fontcolor="black"\];$/);
    if (!edge) return line;
    assert(actions.has(edge[3]), `unknown ${scope} action label: ${edge[3]}`);
    labels.push([edge[2], actions.get(edge[3])]);
    return line.replace(`label="${edge[3]}"`, 'label="Next"');
  }).join('\n');
  const graph = parseAuthorityGraph(normalized, observationFields);
  for (const [to, action] of labels) {
    assert.equal(graph.nodes.get(to).event[0], action, `${scope} label/action mismatch`);
  }
  return graph;
}

export function edgeCoveringTraces({ nodes, edges }, scenarioCount, validateEvent, scope) {
  const outgoing = new Map([...nodes.keys()].map((id) => [id, []]));
  for (const [from, to] of edges) outgoing.get(from).push(to);
  const roots = [...nodes].filter(([, node]) => node.initial).map(([id]) => id);
  assert.deepEqual(roots.map((id) => nodes.get(id).event).sort((a, b) => a[1] - b[1]),
    Array.from({ length: scenarioCount }, (_, scenario) => [0, scenario, 0, 0]));
  for (const node of nodes.values()) {
    validateEvent(node.event);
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
  assert.equal(previous.size, nodes.size, `unreachable dumped ${scope} states`);
  function path(id) {
    const result = [];
    for (let cursor = id; cursor !== null; cursor = previous.get(cursor)) {
      result.push(nodes.get(cursor));
    }
    return result.reverse();
  }
  return [...roots.map(path), ...edges.map(([from, to]) => [...path(from), nodes.get(to)])];
}
