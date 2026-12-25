#!/usr/bin/env node
import { readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { sealSingleFileWithCerinalPublicKey } from "../encrypt.js";

function formatCerinalFilename(date: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}.cerinal`;
}

function printUsage(): void {
  console.log(`使い方:
  cerinal <ファイルパス> [-o <出力先.cerinal>]`);
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    printUsage();
    process.exit(1);
  }

  let outPath: string | undefined;
  const inputs: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token === "-o") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        console.error("エラー: -o の後ろに出力先のファイル名を指定してください。");
        process.exit(1);
      }
      outPath = next;
      i++;
      continue;
    }
    if (token.startsWith("-")) {
      console.error(`エラー: 不明なオプションです (${token})`);
      process.exit(1);
    }
    inputs.push(token);
  }

  if (inputs.length === 0) {
    console.error("エラー: 暗号化するファイルを1つ指定してください。");
    process.exit(1);
  }
  if (inputs.length > 1) {
    console.error("エラー: 暗号化できるのは1ファイルのみです。複数ファイルはZIPなどにまとめてから指定してください。");
    process.exit(1);
  }

  const inputPath = inputs[0]!;
  const stats = statSync(inputPath);
  if (!stats.isFile()) {
    console.error("エラー: ディレクトリは直接暗号化できません。ZIPなどにまとめてから指定してください。");
    process.exit(1);
  }

  const finalOutPath = outPath
    ? (outPath.toLowerCase().endsWith(".cerinal") ? outPath : `${outPath}.cerinal`)
    : formatCerinalFilename();

  const data = new Uint8Array(readFileSync(inputPath));
  const sealed = sealSingleFileWithCerinalPublicKey({
    name: path.basename(inputPath),
    data
  });
  writeFileSync(finalOutPath, sealed.bytes);
  console.log(`暗号化完了: ${finalOutPath}（${sealed.bytes.length} バイト）`);
}

try {
  main();
} catch (err: unknown) {
  console.error("暗号化に失敗しました:", err instanceof Error ? err.message : String(err));
  process.exit(1);
}
