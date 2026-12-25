import { BASE_NONCE_LENGTH, FULL_NONCE_LENGTH } from "../constants.js";
import { CerinalError } from "../errors.js";
import { aeadEncrypt } from "../crypto/aead.js";
import { concatBytes, writeUint32BE, writeUint64BE } from "../crypto/memory.js";

function buildChunkNonce(baseNonce: Uint8Array, index: number, isFinal: boolean): Uint8Array {
  if (baseNonce.length !== BASE_NONCE_LENGTH) {
    throw new CerinalError("INVALID_HEADER", "baseNonce must be 15 bytes");
  }
  const nonce = new Uint8Array(FULL_NONCE_LENGTH);
  nonce.set(baseNonce, 0);
  nonce.set(writeUint64BE(index), 15);
  nonce[23] = isFinal ? 0x01 : 0x00;
  return nonce;
}

function buildChunkAad(
  headerHash: Uint8Array,
  index: number,
  isFinal: boolean,
  plaintextLength: number
): Uint8Array {
  return concatBytes(
    headerHash,
    writeUint64BE(index),
    new Uint8Array([isFinal ? 0x01 : 0x00]),
    writeUint32BE(plaintextLength)
  );
}

export function encryptStreamChunks(
  plaintext: Uint8Array,
  chunkKey: Uint8Array,
  baseNonce: Uint8Array,
  headerHash: Uint8Array,
  chunkSize: number
): Uint8Array {
  const parts: Uint8Array[] = [];
  const totalChunks = Math.max(1, Math.ceil(plaintext.length / chunkSize));

  for (let i = 0; i < totalChunks; i++) {
    const start = i * chunkSize;
    const end = Math.min(start + chunkSize, plaintext.length);
    const chunkPt = plaintext.subarray(start, end);
    const isFinal = i === totalChunks - 1;
    const nonce = buildChunkNonce(baseNonce, i, isFinal);
    const aad = buildChunkAad(headerHash, i, isFinal, chunkPt.length);
    const ct = aeadEncrypt(chunkKey, nonce, chunkPt, aad);
    parts.push(writeUint32BE(ct.length), ct);
  }

  return concatBytes(...parts);
}
