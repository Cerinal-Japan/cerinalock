import {
  BASE_NONCE_LENGTH,
  CERINAL_OFFICIAL_MLKEM768_PUBLIC_KEY,
  CERINAL_OFFICIAL_X25519_PUBLIC_KEY,
  DEFAULT_CHUNK_SIZE,
  DEFAULT_OFFICIAL_PADDING_BLOCK,
  DEK_LENGTH,
  FILE_ID_LENGTH
} from "./constants.js";
import { CerinalError } from "./errors.js";
import { deriveChunkKey } from "./crypto/kdf.js";
import { bytesToHex, concatBytes, secureRandomBytes, zeroize } from "./crypto/memory.js";
import { buildHeaderSection } from "./format/header.js";
import { packSingleFileStream, type CerinalEntryInput, type CerinalManifest } from "./container/manifest.js";
import { encryptStreamChunks } from "./container/streamCipher.js";
import { createHybridPqRecipientSlot } from "./recipients/slots.js";

export type { CerinalEntryInput, CerinalManifest };
export {
  CerinalError,
  CERINAL_OFFICIAL_X25519_PUBLIC_KEY,
  CERINAL_OFFICIAL_MLKEM768_PUBLIC_KEY,
  DEFAULT_OFFICIAL_PADDING_BLOCK
};

export interface OfficialSealOptions {
  x25519PublicKey?: string | Uint8Array;
  mlkem768PublicKey?: string | Uint8Array;
  paddingBlock?: number;
  chunkSize?: number;
  createdAt?: string;
}

export interface SealResult {
  bytes: Uint8Array;
  manifest: CerinalManifest;
  fileIdHex: string;
}

export function sealSingleFileWithCerinalPublicKey(
  entry: CerinalEntryInput,
  options: OfficialSealOptions = {}
): SealResult {
  const chunkSize = options.chunkSize ?? DEFAULT_CHUNK_SIZE;
  const paddingBlock = options.paddingBlock ?? DEFAULT_OFFICIAL_PADDING_BLOCK;

  const dek = secureRandomBytes(DEK_LENGTH);
  const fileId = secureRandomBytes(FILE_ID_LENGTH);
  const baseNonce = secureRandomBytes(BASE_NONCE_LENGTH);

  let chunkKey: Uint8Array | undefined;
  let innerStream: Uint8Array | undefined;
  try {
    const recipient = createHybridPqRecipientSlot(dek, fileId, {
      x25519PublicKey: options.x25519PublicKey ?? CERINAL_OFFICIAL_X25519_PUBLIC_KEY,
      mlkem768PublicKey: options.mlkem768PublicKey ?? CERINAL_OFFICIAL_MLKEM768_PUBLIC_KEY
    });
    const { preambleBytes, headerBytes, headerHash } = buildHeaderSection({
      fileId,
      chunkSize,
      baseNonce,
      recipient,
      paddingBlock
    });

    const packed = packSingleFileStream(entry, paddingBlock, options.createdAt);
    innerStream = packed.stream;
    chunkKey = deriveChunkKey(dek, fileId, headerHash);
    const wireBytes = encryptStreamChunks(innerStream, chunkKey, baseNonce, headerHash, chunkSize);

    return {
      bytes: concatBytes(preambleBytes, headerBytes, wireBytes),
      manifest: packed.manifest,
      fileIdHex: bytesToHex(fileId)
    };
  } finally {
    zeroize(dek, chunkKey, innerStream);
  }
}
