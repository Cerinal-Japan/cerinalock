export const CERINAL_MAGIC = new Uint8Array([0x43, 0x45, 0x52, 0x49, 0x4e, 0x41, 0x4c, 0x00]); // "CERINAL\0"
export const CERINAL_VERSION = 0x0001;
export const PREAMBLE_LENGTH = 17; // 8 magic + 2 version + 2 flags + 1 suite + 4 headerLen

export const FLAG_PADDED = 0x0002;
export const CIPHER_SUITE_1 = 0x01; // XChaCha20-Poly1305 + HKDF-SHA256 + SHA-256
export const SLOT_TYPE_HYBRID_PQ = 0x03; // X25519 + ML-KEM-768 (FIPS 203)

export const FILE_ID_LENGTH = 16;
export const BASE_NONCE_LENGTH = 15;
export const FULL_NONCE_LENGTH = 24;
export const DEK_LENGTH = 32;
export const KEY_LENGTH = 32;
export const PUBKEY_LENGTH = 32;
export const FINGERPRINT_LENGTH = 16;
export const MLKEM768_PUBKEY_LENGTH = 1_184;

export const DEFAULT_CHUNK_SIZE = 65_536; // 64 KiB
export const MIN_CHUNK_SIZE = 1_024; // 1 KiB
export const MAX_CHUNK_SIZE = 16_777_216; // 16 MiB
export const MAX_HEADER_LENGTH = 1_048_576; // 1 MiB
export const MAX_MANIFEST_LENGTH = 4_194_304; // 4 MiB
export const MAX_PADDING_BLOCK = 1_048_576; // 1 MiB

// ドメイン分離プレフィックス
const encoder = new TextEncoder();
export const DOMAIN_WRAP_PQ = encoder.encode("cerinal-v1-wrap-hybrid-pq");
export const DOMAIN_WRAP_PQ_AAD = encoder.encode("cerinal-v1-wrap-hybrid-pq-aad");
export const DOMAIN_CHUNK_KEY = encoder.encode("cerinal-v1-chunk-key");
export const DOMAIN_PQ_FP = encoder.encode("cerinal-v1-pq-fp");

// 公開鍵プレフィックス
export const KEY_PREFIX_X25519_PUB = "cerinal-pub-x25519:";
export const KEY_PREFIX_MLKEM768_PUB = "cerinal-pub-mlkem768:";

// 耐量子ハイブリッド公開
export const CERINAL_OFFICIAL_X25519_PUBLIC_KEY =
  "cerinal-pub-x25519:Q5uPbPwf-_rOIMYkL3jbuG7yeeXmh-8NJAlQHvZyRmI";
export const CERINAL_OFFICIAL_MLKEM768_PUBLIC_KEY =
  "cerinal-pub-mlkem768:cxUVOAJVatYE0Pgj9KCGSJu8sSWlwehkHcewsBB0obdjmNLC3xqpTkmrmpCZy7ktGtO5ZGGmKxcZ0YkuLUgyeENzs-cpguRiiSeRgMh31JYrpaybY3UHV2yApeSxr_ae-EgtjOwexEK9FmtAAIJbwNqO6icmFPgLvkAPebwmcFsStiuYX4e3H-wL5eBz2cmFBbCJOMWwW6uAwnsB8Rl3hyzCQ-y9YINAxWUHKZNzWEO4RCVvLRBMk6J5ZestYGdUdGw7GIuF02yzRrqbPvRJ-vqmLCEYe1UfklGO9ww1vpgiiXJmpKa9KqCR2yM7fqzBwALJx7fKMrq0BLMGBfOLVLjMCLZiBBbBeUGu3aFbhLM_C_WRnmTJZgNN5ZoTWCNrvjIJ56J7eNRxcIRta8sEHrt5SRwdraYyxisKqSU7avgjEQhGdVU2GBshlbagRXpUW4yQmTvJAAg4TzS9QFVEwEldKwh94DJcbtEr8zsc8IuuDYim7PUYEIsgMQdjcOtzt_RyYFGbNIeMZuBUDPWaWFNCx6M55wAlN2Igh6uR6-Jk3qB7O2iT8-O7aQut5yOJGdtqGNtpw_oFqpFVAAOAt4Jm3uuaaVGObLi9PCBDUiGnmugKenQ4zLK1JSuZeCw0j7DEwAtsmtnOQjx4FpVXOkYkqDyHh-YkBafOPiAXHDc2gDeQapYJDuwED9PC4qQjYCUIHsWyuhqha7d2ixoakFYBTiVGo0MywBG1ZAyZlJtYBYvEIYkamPGOMqaaljQ_K2GtNWRAAiqDAWC5L8XOC1eceSKIHQE5LsGUNvZ_wCQGb3WZ-naChvYQgdUi4WAJHFabHcMBopcLq3sjhsa6xoWZjDxbYVIjQucS98t5iuGclvycgiCtb6Y2bogaEzwhgEFDv3YTcFcViKkixni1_kKGiAjK82J0UQbGGOM5J7oYnMQhV7Wqncy-1Ry3iCnB-exNI_CZGdnLslNIwoKIWDeyDnCVtkMSvpMF_dOeuLhSnHSWJfcaWCNdnwJ5Y0V2NQTG-BC2NmOmrlE5kCaYQdxriCwQq_W5qCKJpeJmmDSoxjuRcGZw1-R7icR_JqNcinsESdGKPkZht3Ol1Cq4UkUHw6UJqBUwhhMVARCRi_HEPcUA9TJHjYNX1dOQj_Oyq5pmCquh98sykCMQbMIpt5la6KOOXnO9dpJgnhgRs6M9ZxadY3JoxylEXstJrVanGXs6WtUMSpepcoRN31SPJcqMC9dixsCHzvNqjwGIQ7o-iNJT9HCZWJkRbfIOcptbdBovxqEtx9w09OVRXGt-iOeivJs5KDR2JTmRsjoewZZubNfAGpqKRzMZ9ktFhxsfHMcxzydOsoxfm-KxrfK6BjpZ0HEjCkNxXMOrlIDG4qY34_SQFyuXS2kvHBvG0sVJbHs0eIWsSHtQ4sei8ndQziK8GhOTNep5GKAQFniRBfZ7PbxpcbMqGKFr6pNx04g7llCyThOqk0ApECHA41c0kbvHLrh2ZKuA8PWS1FgdnqxPOplwgJDEWDAbREgiWbw9wcVriyA34gcjrUZlx8R7W_sMu3Bg4xTCAD2b5XviUcE";
export const DEFAULT_OFFICIAL_PADDING_BLOCK = 4_096;
