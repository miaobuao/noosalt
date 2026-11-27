export function computeFileDigest(text: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return `fnv_${h.toString(16).padStart(8, "0")}_${text.length}`;
}

export interface FileObservationRecord {
  hash: string;
  observedAt: number;
}

/**
 * Tracks per-thread file reads & writes so `edit` enforces Read-Before-Edit and
 * optimistic CAS staleness checks against concurrent/external file changes.
 */
export class FsObservationTracker {
  private readonly records = new Map<string, FileObservationRecord>();

  private key(threadId: string, path: string): string {
    return `${threadId}::${path}`;
  }

  recordRead(threadId: string, path: string, content: string): string {
    const hash = computeFileDigest(content);
    this.records.set(this.key(threadId, path), {
      hash,
      observedAt: Date.now(),
    });
    return hash;
  }

  getObservation(threadId: string, path: string): FileObservationRecord | null {
    return this.records.get(this.key(threadId, path)) ?? null;
  }

  clearThread(threadId: string): void {
    const prefix = `${threadId}::`;
    for (const k of this.records.keys()) {
      if (k.startsWith(prefix)) this.records.delete(k);
    }
  }
}
