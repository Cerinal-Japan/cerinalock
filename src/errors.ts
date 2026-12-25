export type CerinalErrorCode =
  | "INVALID_HEADER"
  | "HEADER_TOO_LARGE"
  | "INVALID_CBOR"
  | "INVALID_MANIFEST"
  | "INVALID_KEY"
  | "INVALID_OPTIONS";

export class CerinalError extends Error {
  public readonly code: CerinalErrorCode;

  constructor(code: CerinalErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "CerinalError";
    this.code = code;
  }
}
