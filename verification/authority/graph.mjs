import assert from 'node:assert/strict';

function tuple(label, name, length) {
  const matches = [...label.matchAll(new RegExp(`${name} = <<([\\d, \\-]+)>>`, 'g'))];
  assert.equal(matches.length, 1, `expected one ${name} tuple`);
  const fields = matches[0][1].split(',').map((value) => value.trim());
  assert(fields.every((value) => /^-?\d+$/.test(value)), `invalid ${name} integer`);
  const values = fields.map(Number);
  assert.equal(values.length, length, `invalid ${name} tuple length`);
  assert(values.every(Number.isSafeInteger), `invalid ${name} integer`);
  return values;
}

// Deliberately accepts only the pinned TLC DOT dialect. Unknown output fails
// closed instead of silently dropping states or transitions from replay.
export function parseGraph(text, observationFields = 11) {
  assert(Number.isSafeInteger(observationFields) && observationFields > 0, 'invalid observation shape');
  const lines = text.split('\n').map((line) => line.trim()).filter(Boolean);
  assert.deepEqual(lines.splice(0, 4), [
    'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";',
  ], 'unrecognized TLC DOT envelope');
  assert.deepEqual(lines.splice(-2), ['}', '}'], 'truncated TLC DOT envelope');
  const nodes = new Map();
  const edges = [];
  const stutters = [];
  for (const line of lines) {
    const edge = line.match(/^(-?\d+) -> (-?\d+) \[(.+)\];$/);
    if (edge) {
      if (edge[3] === 'style="dashed"') {
        assert.equal(edge[1], edge[2], 'non-stuttering dashed edge');
        stutters.push(edge[1]);
      } else {
        assert.equal(edge[3], 'label="Next",color="black",fontcolor="black"');
        edges.push([edge[1], edge[2]]);
      }
      continue;
    }
    const node = line.match(/^(-?\d+) \[label="(.*)"(,style = filled)?\];?$/);
    if (node) {
      assert(!nodes.has(node[1]), `duplicate state ${node[1]}`);
      nodes.set(node[1], {
        event: tuple(node[2], 'event', 4),
        observation: tuple(node[2], 'observation', observationFields),
        initial: node[3] !== undefined,
      });
      continue;
    }
    assert(
      /^\{rank = same; (?:-?\d+;)+\}$/.test(line),
      `unrecognized TLC DOT line: ${line.slice(0, 120)}`,
    );
  }
  assert(nodes.size > 0 && edges.length > 0, 'empty state graph');
  assert(stutters.every((id) => nodes.has(id)), 'stutter references an unknown state');
  for (const [from, to] of edges) {
    assert(nodes.has(from) && nodes.has(to), 'edge references an unknown state');
    assert.notEqual(nodes.get(to).event[0], 0, 'transition into an initial state');
  }
  return { nodes, edges };
}

export function replayTraces(graph) {
  const { nodes, edges } = graph;
  const outgoing = new Map([...nodes.keys()].map((id) => [id, []]));
  for (const [from, to] of edges) outgoing.get(from).push(to);
  const roots = [...nodes].filter(([, node]) => node.initial).map(([id]) => id);
  assert.deepEqual(roots.map((id) => nodes.get(id).event[1]).sort(), [0, 2]);
  assert(roots.every((id) => nodes.get(id).event[0] === 0));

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
  assert.equal(previous.size, nodes.size, 'unreachable dumped states');
  function path(id) {
    const result = [];
    for (let cursor = id; cursor !== null; cursor = previous.get(cursor)) {
      result.push(nodes.get(cursor));
    }
    return result.reverse();
  }
  // Every edge, including non-tree edges, gets a shortest executable prefix.
  return [...roots.map(path), ...edges.map(([from, to]) => [...path(from), nodes.get(to)])];
}

export function encodeTraces(traces) {
  return traces.map((trace) => trace.map(({ event, observation }) =>
    `${event.join(',')}\t${observation.join(',')}\n`).join('')).join('');
}
