export function collectTransferables(value: unknown): Transferable[] {
  const transferSet = new Set<Transferable>();
  const visited = new Set<object>();

  function walk(node: unknown): void {
    if (node === null || node === undefined || typeof node !== "object") {
      return;
    }
    if (node instanceof ArrayBuffer) {
      transferSet.add(node);
      return;
    }
    if (ArrayBuffer.isView(node)) {
      if (
        node.buffer instanceof ArrayBuffer &&
        node.byteLength > 0 &&
        node.byteOffset === 0 &&
        node.byteLength === node.buffer.byteLength
      ) {
        transferSet.add(node.buffer);
      }
      return;
    }
    if (visited.has(node)) {
      return;
    }
    visited.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        walk(node[i]);
      }
      return;
    }

    const record = node as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      walk(record[key]);
    }
  }

  walk(value);
  return Array.from(transferSet);
}
