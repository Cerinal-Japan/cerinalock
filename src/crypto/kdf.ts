import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { DOMAIN_CHUNK_KEY, KEY_LENGTH } from "../constants.js";
import { concatBytes } from "./memory.js";

export function deriveHkdfKey(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number = KEY_LENGTH
): Uint8Array {
  return hkdf(sha256, ikm, salt, info, length);
}

export function deriveChunkKey(
  dek: Uint8Array,
  fileId: Uint8Array,
  headerHash: Uint8Array
): Uint8Array {
  return deriveHkdfKey(dek, fileId, concatBytes(DOMAIN_CHUNK_KEY, headerHash), KEY_LENGTH);
}

export function computeSha256(data: Uint8Array): Uint8Array {
  return sha256(data);
}
