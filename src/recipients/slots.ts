import {
  DEK_LENGTH,
  DOMAIN_WRAP_PQ,
  DOMAIN_WRAP_PQ_AAD,
  FULL_NONCE_LENGTH,
  KEY_LENGTH,
  SLOT_TYPE_HYBRID_PQ
} from "../constants.js";
import { CerinalError } from "../errors.js";
import { aeadEncrypt } from "../crypto/aead.js";
import {
  computeHybridPqFingerprint,
  computeX25519SharedSecret,
  generateEphemeralX25519KeyPair,
  mlKem768Encapsulate,
  parseMlKem768PublicKey,
  parseX25519PublicKey
} from "../crypto/asymmetric.js";
import { computeSha256, deriveHkdfKey } from "../crypto/kdf.js";
import { concatBytes, secureRandomBytes, zeroize } from "../crypto/memory.js";
import type { HybridPqRecipientSlot } from "../format/header.js";

export interface HybridPqRecipientSpec {
  x25519PublicKey: string | Uint8Array;
  mlkem768PublicKey: string | Uint8Array;
}

export function createHybridPqRecipientSlot(
  dek: Uint8Array,
  fileId: Uint8Array,
  spec: HybridPqRecipientSpec
): HybridPqRecipientSlot {
  if (dek.length !== DEK_LENGTH) {
    throw new CerinalError("INVALID_KEY", "DEK must be 32 bytes");
  }
  const x25519Pub = parseX25519PublicKey(spec.x25519PublicKey);
  const mlkem768Pub = parseMlKem768PublicKey(spec.mlkem768PublicKey);
  const recipientFp = computeHybridPqFingerprint(x25519Pub, mlkem768Pub);
  const ephemeral = generateEphemeralX25519KeyPair();

  let x25519Shared: Uint8Array | undefined;
  let mlkemShared: Uint8Array | undefined;
  let ikm: Uint8Array | undefined;
  let kek: Uint8Array | undefined;
  try {
    x25519Shared = computeX25519SharedSecret(ephemeral.secretKey, x25519Pub);
    const encapsulated = mlKem768Encapsulate(mlkem768Pub);
    mlkemShared = encapsulated.sharedSecret;
    const mlkemPubHash = computeSha256(mlkem768Pub);
    const mlkemCtHash = computeSha256(encapsulated.cipherText);

    ikm = concatBytes(mlkemShared, x25519Shared);
    const info = concatBytes(
      DOMAIN_WRAP_PQ,
      ephemeral.publicKey,
      x25519Pub,
      mlkemPubHash,
      mlkemCtHash,
      fileId
    );
    kek = deriveHkdfKey(ikm, fileId, info, KEY_LENGTH);

    const nonce = secureRandomBytes(FULL_NONCE_LENGTH);
    const aad = concatBytes(DOMAIN_WRAP_PQ_AAD, recipientFp, ephemeral.publicKey, mlkemCtHash, fileId);
    const wrappedDek = aeadEncrypt(kek, nonce, dek, aad);

    return {
      type: SLOT_TYPE_HYBRID_PQ,
      recipientFp,
      ephemeralPub: ephemeral.publicKey,
      mlkemCt: encapsulated.cipherText,
      nonce,
      wrappedDek
    };
  } finally {
    zeroize(ephemeral.secretKey, x25519Shared, mlkemShared, ikm, kek);
  }
}
