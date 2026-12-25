import {
  BASE_NONCE_LENGTH,
  CERINAL_MAGIC,
  CERINAL_VERSION,
  CIPHER_SUITE_1,
  FILE_ID_LENGTH,
  FLAG_PADDED,
  MAX_CHUNK_SIZE,
  MAX_HEADER_LENGTH,
  MAX_PADDING_BLOCK,
  MIN_CHUNK_SIZE,
  PREAMBLE_LENGTH,
  SLOT_TYPE_HYBRID_PQ
} from "../constants.js";
import { CerinalError } from "../errors.js";
import { computeSha256 } from "../crypto/kdf.js";
import { concatBytes, writeUint16BE, writeUint32BE } from "../crypto/memory.js";
import { encodeCbor, type CborIntMap, type CborValue } from "./cbor.js";

export interface HybridPqRecipientSlot {
  type: typeof SLOT_TYPE_HYBRID_PQ;
  recipientFp: Uint8Array;
  ephemeralPub: Uint8Array;
  mlkemCt: Uint8Array;
  nonce: Uint8Array;
  wrappedDek: Uint8Array;
}

export interface CerinalHeader {
  fileId: Uint8Array;
  chunkSize: number;
  baseNonce: Uint8Array;
  recipient: HybridPqRecipientSlot;
  paddingBlock: number;
}

function encodeHybridPqSlot(slot: HybridPqRecipientSlot): CborIntMap {
  return new Map<number, CborValue>([
    [1, SLOT_TYPE_HYBRID_PQ],
    [2, slot.recipientFp],
    [3, slot.ephemeralPub],
    [4, slot.mlkemCt],
    [5, slot.nonce],
    [6, slot.wrappedDek]
  ]);
}

export function buildHeaderSection(
  header: CerinalHeader
): { preambleBytes: Uint8Array; headerBytes: Uint8Array; headerHash: Uint8Array } {
  if (header.fileId.length !== FILE_ID_LENGTH) {
    throw new CerinalError("INVALID_HEADER", `fileId must be ${FILE_ID_LENGTH} bytes`);
  }
  if (header.baseNonce.length !== BASE_NONCE_LENGTH) {
    throw new CerinalError("INVALID_HEADER", `baseNonce must be ${BASE_NONCE_LENGTH} bytes`);
  }
  if (
    !Number.isInteger(header.chunkSize) ||
    header.chunkSize < MIN_CHUNK_SIZE ||
    header.chunkSize > MAX_CHUNK_SIZE
  ) {
    throw new CerinalError("INVALID_OPTIONS", `chunkSize must be in ${MIN_CHUNK_SIZE}..${MAX_CHUNK_SIZE}`);
  }
  if (header.paddingBlock < 0 || header.paddingBlock > MAX_PADDING_BLOCK) {
    throw new CerinalError("INVALID_OPTIONS", `paddingBlock must be in 0..${MAX_PADDING_BLOCK}`);
  }

  const flags = header.paddingBlock > 0 ? FLAG_PADDED : 0;
  const map = new Map<number, CborValue>([
    [1, header.fileId],
    [2, header.chunkSize],
    [3, header.baseNonce],
    [4, [encodeHybridPqSlot(header.recipient)]]
  ]);
  if (header.paddingBlock > 0) {
    map.set(5, header.paddingBlock);
  }

  const headerBytes = encodeCbor(map);
  if (headerBytes.length === 0 || headerBytes.length > MAX_HEADER_LENGTH) {
    throw new CerinalError("HEADER_TOO_LARGE", `Header length ${headerBytes.length} exceeds limit`);
  }

  const preambleBytes = new Uint8Array(PREAMBLE_LENGTH);
  preambleBytes.set(CERINAL_MAGIC, 0);
  const view = new DataView(preambleBytes.buffer);
  writeUint16BE(view, 8, CERINAL_VERSION);
  writeUint16BE(view, 10, flags);
  preambleBytes[12] = CIPHER_SUITE_1;
  preambleBytes.set(writeUint32BE(headerBytes.length), 13);

  const headerHash = computeSha256(concatBytes(preambleBytes, headerBytes));
  return { preambleBytes, headerBytes, headerHash };
}
