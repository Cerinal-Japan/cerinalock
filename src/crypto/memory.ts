/**
 * バイト配列ユーティリティ・乱数生成・メモリ消去ヘルパー。
 */

export function zeroize(...buffers: (Uint8Array | undefined | null)[]): void {
  for (const buf of buffers) {
    if (buf) {
      buf.fill(0);
    }
  }
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const arr of arrays) {
    total += arr.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

export function writeUint16BE(view: DataView, offset: number, value: number): void {
  view.setUint16(offset, value, false);
}

export function writeUint32BE(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0, false);
  return out;
}

export function writeUint64BE(value: bigint | number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

export function base64UrlToBytes(input: string): Uint8Array {
  const normalized = input.trim().replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
    throw new Error("Invalid base64url characters");
  }
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  if (typeof atob === "function") {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }
  return new Uint8Array(Buffer.from(padded, "base64"));
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function secureRandomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  if (typeof globalThis.crypto?.getRandomValues !== "function") {
    throw new Error("CSPRNG (crypto.getRandomValues) is unavailable");
  }
  const MAX_STEP = 65_536;
  for (let offset = 0; offset < length; offset += MAX_STEP) {
    const end = Math.min(offset + MAX_STEP, length);
    globalThis.crypto.getRandomValues(out.subarray(offset, end));
  }
  return out;
}
