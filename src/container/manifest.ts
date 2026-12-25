import { MAX_MANIFEST_LENGTH } from "../constants.js";
import { CerinalError } from "../errors.js";
import { concatBytes, secureRandomBytes, writeUint32BE } from "../crypto/memory.js";

export interface CerinalEntryInput {
  name: string;
  mimeType?: string;
  data: Uint8Array;
}

export interface CerinalManifestEntry {
  name: string;
  mimeType: string;
  size: number;
}

export interface CerinalManifest {
  v: 1;
  createdAt: string;
  paddingBytes: number;
  entries: CerinalManifestEntry[];
}

function normalizeEntryName(rawName: string): string {
  const base = rawName.replace(/\0/g, "").split(/[/\\]/).pop()?.trim() || "";
  if (!base || base === "." || base === "..") {
    return "document.bin";
  }
  return base;
}

export function packSingleFileStream(
  entry: CerinalEntryInput,
  paddingBlock: number,
  createdAt: string = new Date().toISOString()
): { stream: Uint8Array; manifest: CerinalManifest } {
  const cleanName = normalizeEntryName(entry.name);
  const manifestEntry: CerinalManifestEntry = {
    name: cleanName,
    mimeType: entry.mimeType && entry.mimeType.trim() ? entry.mimeType.trim() : "application/octet-stream",
    size: entry.data.length
  };

  const buildManifest = (paddingBytes: number): { jsonBytes: Uint8Array; manifest: CerinalManifest } => {
    const manifest: CerinalManifest = {
      v: 1,
      createdAt,
      paddingBytes,
      entries: [manifestEntry]
    };
    return {
      jsonBytes: new TextEncoder().encode(JSON.stringify(manifest)),
      manifest
    };
  };

  let paddingBytes = 0;
  let { jsonBytes, manifest } = buildManifest(0);

  if (paddingBlock > 0) {
    const unpaddedTotal = 4 + jsonBytes.length + entry.data.length;
    const remainder = unpaddedTotal % paddingBlock;
    if (remainder !== 0) {
      paddingBytes = paddingBlock - remainder;
      ({ jsonBytes, manifest } = buildManifest(paddingBytes));
      const adjustedTotal = 4 + jsonBytes.length + entry.data.length + paddingBytes;
      const delta = adjustedTotal % paddingBlock;
      if (delta !== 0) {
        paddingBytes += paddingBlock - delta;
        ({ jsonBytes, manifest } = buildManifest(paddingBytes));
      }
    }
  }

  if (jsonBytes.length > MAX_MANIFEST_LENGTH) {
    throw new CerinalError("INVALID_MANIFEST", "Manifest exceeds maximum size");
  }

  const parts: Uint8Array[] = [writeUint32BE(jsonBytes.length), jsonBytes, entry.data];
  if (paddingBytes > 0) {
    parts.push(secureRandomBytes(paddingBytes));
  }
  return { stream: concatBytes(...parts), manifest };
}
