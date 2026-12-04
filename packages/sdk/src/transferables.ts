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

function cloneViewToOwnedBuffer(view: ArrayBufferView): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(view.byteLength);
  if (view.byteLength > 0) {
    copy.set(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
  }
  return copy;
}

function cloneArrayBuffer(buf: ArrayBuffer): ArrayBuffer {
  return buf.slice(0);
}

/**
 * Prepares an RPC payload for `MessagePort.postMessage` with normalized transfer ownership:
 * every non-empty `ArrayBuffer` or `ArrayBufferView` is copied into a fresh owned `ArrayBuffer`
 * of its exact byte length and listed in `transferables`, guaranteeing caller buffers are never
 * unexpectedly neutered across Web vs Native transports and sub-slices never leak parent buffers.
 */
export function preparePortMessage<T>(value: T): {
  message: T;
  transferables: Transferable[];
} {
  const transferables: Transferable[] = [];
  const seen = new Map<object, unknown>();

  function cloneNode(node: unknown): unknown {
    if (node === null || node === undefined || typeof node !== "object") {
      return node;
    }
    if (node instanceof ArrayBuffer) {
      if (node.byteLength === 0) {
        return new ArrayBuffer(0);
      }
      const owned = cloneArrayBuffer(node);
      transferables.push(owned);
      return owned;
    }
    if (ArrayBuffer.isView(node)) {
      if (node.byteLength === 0) {
        return new Uint8Array(0);
      }
      const owned = cloneViewToOwnedBuffer(node);
      transferables.push(owned.buffer);
      return owned;
    }
    if (seen.has(node)) {
      return seen.get(node);
    }
    if (Array.isArray(node)) {
      let changed = false;
      const out: unknown[] = Array.from({ length: node.length });
      seen.set(node, out);
      for (let i = 0; i < node.length; i++) {
        const orig = node[i];
        const cloned = cloneNode(orig);
        out[i] = cloned;
        if (cloned !== orig) changed = true;
      }
      if (!changed) {
        seen.set(node, node);
        return node;
      }
      return out;
    }
    const proto = Object.getPrototypeOf(node);
    if (proto !== Object.prototype && proto !== null) {
      return node;
    }
    const record = node as Record<string, unknown>;
    const keys = Object.keys(record);
    let changed = false;
    const out: Record<string, unknown> = proto === null ? Object.create(null) : {};
    seen.set(node, out);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i]!;
      const orig = record[k];
      const cloned = cloneNode(orig);
      out[k] = cloned;
      if (cloned !== orig) changed = true;
    }
    if (!changed) {
      seen.set(node, node);
      return node;
    }
    return out;
  }

  const message = cloneNode(value) as T;
  return { message, transferables };
}
