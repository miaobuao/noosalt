import { concatBytes } from "./blake3.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export class CanonicalCborEncoder {
  private readonly chunks: Uint8Array[] = [];

  private writeHead(major: number, value: bigint): void {
    const prefix = major << 5;
    if (value <= 23n) {
      this.chunks.push(new Uint8Array([prefix | Number(value)]));
    } else if (value <= 0xffn) {
      this.chunks.push(new Uint8Array([prefix | 24, Number(value)]));
    } else if (value <= 0xffffn) {
      const buf = new Uint8Array(3);
      buf[0] = prefix | 25;
      new DataView(buf.buffer).setUint16(1, Number(value), false);
      this.chunks.push(buf);
    } else if (value <= 0xffffffffn) {
      const buf = new Uint8Array(5);
      buf[0] = prefix | 26;
      new DataView(buf.buffer).setUint32(1, Number(value), false);
      this.chunks.push(buf);
    } else {
      const buf = new Uint8Array(9);
      buf[0] = prefix | 27;
      new DataView(buf.buffer).setBigUint64(1, value, false);
      this.chunks.push(buf);
    }
  }

  unsigned(value: bigint): void {
    this.writeHead(0, value);
  }

  bytes(value: Uint8Array): void {
    this.writeHead(2, BigInt(value.length));
    this.chunks.push(value);
  }

  text(value: string): void {
    const encoded = textEncoder.encode(value);
    this.writeHead(3, BigInt(encoded.length));
    this.chunks.push(encoded);
  }

  array(len: number): void {
    this.writeHead(4, BigInt(len));
  }

  finish(): Uint8Array {
    return concatBytes(this.chunks);
  }
}

export class CanonicalCborDecoder {
  private offset = 0;
  private readonly bytes: Uint8Array;
  private readonly view: DataView;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  private readHead(expectedMajor: number): bigint {
    if (this.offset >= this.bytes.length) {
      throw new Error("unexpected eof");
    }
    const first = this.bytes[this.offset++]!;
    const major = first >> 5;
    const ai = first & 0x1f;
    if (major !== expectedMajor) {
      throw new Error("unexpected cbor major type");
    }
    if (ai <= 23) {
      return BigInt(ai);
    }
    if (ai === 24) {
      if (this.offset + 1 > this.bytes.length) throw new Error("unexpected eof");
      const val = this.bytes[this.offset++]!;
      if (val < 24) throw new Error("non-canonical u8");
      return BigInt(val);
    }
    if (ai === 25) {
      if (this.offset + 2 > this.bytes.length) throw new Error("unexpected eof");
      const val = this.view.getUint16(this.offset, false);
      this.offset += 2;
      if (val <= 0xff) throw new Error("non-canonical u16");
      return BigInt(val);
    }
    if (ai === 26) {
      if (this.offset + 4 > this.bytes.length) throw new Error("unexpected eof");
      const val = this.view.getUint32(this.offset, false);
      this.offset += 4;
      if (val <= 0xffff) throw new Error("non-canonical u32");
      return BigInt(val);
    }
    if (ai === 27) {
      if (this.offset + 8 > this.bytes.length) throw new Error("unexpected eof");
      const val = this.view.getBigUint64(this.offset, false);
      this.offset += 8;
      if (val <= 0xffffffffn) throw new Error("non-canonical u64");
      return val;
    }
    throw new Error("unsupported cbor additional info");
  }

  arrayLen(expectedLen?: number): number {
    const raw = this.readHead(4);
    if (raw > 1024n) throw new Error("array too large");
    const len = Number(raw);
    if (expectedLen !== undefined && len !== expectedLen) {
      throw new Error("unexpected array length");
    }
    return len;
  }

  unsigned(): bigint {
    return this.readHead(0);
  }

  fixedBytes(expectedLen: number): Uint8Array {
    const len = this.readHead(2);
    if (len !== BigInt(expectedLen)) throw new Error("unexpected byte length");
    if (this.offset + expectedLen > this.bytes.length) throw new Error("unexpected eof");
    const slice = this.bytes.subarray(this.offset, this.offset + expectedLen);
    this.offset += expectedLen;
    return slice;
  }

  text(maxBytes: number): string {
    const rawLen = this.readHead(3);
    if (rawLen > BigInt(maxBytes)) throw new Error("text exceeds max length");
    const len = Number(rawLen);
    if (this.offset + len > this.bytes.length) throw new Error("unexpected eof");
    const slice = this.bytes.subarray(this.offset, this.offset + len);
    this.offset += len;
    return textDecoder.decode(slice);
  }

  ensureFinished(): void {
    if (this.offset !== this.bytes.length) {
      throw new Error("trailing bytes");
    }
  }
}
