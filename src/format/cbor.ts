import { CerinalError } from "../errors.js";
import { concatBytes } from "../crypto/memory.js";

export type CborValue = number | Uint8Array | CborValue[] | CborIntMap;
export type CborIntMap = Map<number, CborValue>;

function encodeHead(majorType: number, value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new CerinalError("INVALID_CBOR", `Unsupported CBOR integer value: ${value}`);
  }
  const mt = majorType << 5;
  if (value <= 23) return new Uint8Array([mt | value]);
  if (value <= 0xff) return new Uint8Array([mt | 24, value]);
  if (value <= 0xffff) {
    const out = new Uint8Array(3);
    out[0] = mt | 25;
    new DataView(out.buffer).setUint16(1, value, false);
    return out;
  }
  if (value <= 0xffffffff) {
    const out = new Uint8Array(5);
    out[0] = mt | 26;
    new DataView(out.buffer).setUint32(1, value, false);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = mt | 27;
  new DataView(out.buffer).setBigUint64(1, BigInt(value), false);
  return out;
}

export function encodeCbor(value: CborValue): Uint8Array {
  if (typeof value === "number") {
    return encodeHead(0, value);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeHead(2, value.length), value);
  }
  if (Array.isArray(value)) {
    const parts: Uint8Array[] = [encodeHead(4, value.length)];
    for (const item of value) {
      parts.push(encodeCbor(item));
    }
    return concatBytes(...parts);
  }
  if (value instanceof Map) {
    const entries = Array.from(value.entries()).sort((a, b) => a[0] - b[0]);
    const parts: Uint8Array[] = [encodeHead(5, entries.length)];
    let prevKey = -1;
    for (const [k, v] of entries) {
      if (!Number.isSafeInteger(k) || k < 0 || k === prevKey) {
        throw new CerinalError("INVALID_CBOR", `Invalid or duplicate CBOR map key: ${k}`);
      }
      prevKey = k;
      parts.push(encodeHead(0, k));
      parts.push(encodeCbor(v));
    }
    return concatBytes(...parts);
  }
  throw new CerinalError("INVALID_CBOR", "Unsupported CBOR value type");
}
