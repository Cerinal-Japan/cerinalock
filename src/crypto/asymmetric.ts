import { x25519 } from "@noble/curves/ed25519";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { sha256 } from "@noble/hashes/sha2";
import {
  DOMAIN_PQ_FP,
  FINGERPRINT_LENGTH,
  KEY_PREFIX_MLKEM768_PUB,
  KEY_PREFIX_X25519_PUB,
  MLKEM768_PUBKEY_LENGTH,
  PUBKEY_LENGTH
} from "../constants.js";
import { CerinalError } from "../errors.js";
import { base64UrlToBytes, concatBytes, secureRandomBytes } from "./memory.js";

function decodePublicKey(
  input: string | Uint8Array,
  prefix: string,
  expectedLen: number,
  label: string
): Uint8Array {
  if (input instanceof Uint8Array) {
    if (input.length !== expectedLen) {
      throw new CerinalError("INVALID_KEY", `${label} must be ${expectedLen} bytes`);
    }
    return input;
  }
  const trimmed = input.trim();
  if (!trimmed.startsWith(prefix)) {
    throw new CerinalError("INVALID_KEY", `${label} must start with "${prefix}"`);
  }
  let bytes: Uint8Array;
  try {
    bytes = base64UrlToBytes(trimmed.slice(prefix.length));
  } catch (cause) {
    throw new CerinalError("INVALID_KEY", `Invalid base64url encoding in ${label}`, { cause });
  }
  if (bytes.length !== expectedLen) {
    throw new CerinalError("INVALID_KEY", `${label} must decode to ${expectedLen} bytes`);
  }
  return bytes;
}

export function computeHybridPqFingerprint(x25519Pub: Uint8Array, mlkem768Pub: Uint8Array): Uint8Array {
  if (x25519Pub.length !== PUBKEY_LENGTH) {
    throw new CerinalError("INVALID_KEY", "X25519 public key must be 32 bytes");
  }
  if (mlkem768Pub.length !== MLKEM768_PUBKEY_LENGTH) {
    throw new CerinalError("INVALID_KEY", `ML-KEM-768 public key must be ${MLKEM768_PUBKEY_LENGTH} bytes`);
  }
  return sha256(concatBytes(DOMAIN_PQ_FP, x25519Pub, mlkem768Pub)).subarray(0, FINGERPRINT_LENGTH);
}

export function parseX25519PublicKey(input: string | Uint8Array): Uint8Array {
  return decodePublicKey(input, KEY_PREFIX_X25519_PUB, PUBKEY_LENGTH, "X25519 public key");
}

export function parseMlKem768PublicKey(input: string | Uint8Array): Uint8Array {
  return decodePublicKey(input, KEY_PREFIX_MLKEM768_PUB, MLKEM768_PUBKEY_LENGTH, "ML-KEM-768 public key");
}

export function generateEphemeralX25519KeyPair(): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const secretKey = secureRandomBytes(PUBKEY_LENGTH);
  return {
    publicKey: x25519.getPublicKey(secretKey),
    secretKey
  };
}

export function computeX25519SharedSecret(secretKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  const shared = x25519.getSharedSecret(secretKey, publicKey);
  let nonZero = 0;
  for (let i = 0; i < shared.length; i++) {
    nonZero |= shared[i]!;
  }
  if (nonZero === 0) {
    throw new CerinalError("INVALID_KEY", "X25519 shared secret is all-zero");
  }
  return shared;
}

export function mlKem768Encapsulate(publicKey: Uint8Array): {
  cipherText: Uint8Array;
  sharedSecret: Uint8Array;
} {
  if (publicKey.length !== MLKEM768_PUBKEY_LENGTH) {
    throw new CerinalError("INVALID_KEY", `ML-KEM-768 public key must be ${MLKEM768_PUBKEY_LENGTH} bytes`);
  }
  return ml_kem768.encapsulate(publicKey);
}
