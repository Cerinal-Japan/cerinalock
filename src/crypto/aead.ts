import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { FULL_NONCE_LENGTH, KEY_LENGTH } from "../constants.js";
import { CerinalError } from "../errors.js";

export function aeadEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  if (key.length !== KEY_LENGTH) {
    throw new CerinalError("INVALID_KEY", "AEAD key must be 32 bytes");
  }
  if (nonce.length !== FULL_NONCE_LENGTH) {
    throw new CerinalError("INVALID_OPTIONS", "XChaCha20-Poly1305 nonce must be 24 bytes");
  }
  return xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
}
