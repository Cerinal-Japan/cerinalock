# Cerinalock

Cerinal Japan向けの耐量子ハイブリッド暗号化専用ライブラリ

- **暗号方式**: `X25519 + ML-KEM-768`（NIST FIPS 203・スロット`0x03`）＋`XChaCha20-Poly1305`＋`HKDF-SHA256`＋`SHA-256`
- **パディング**: 4 KiB境界へ自動パディング

## 初回起動時のインストール

```bash
npm install
npm run build
npm link
```

## CLIの使い方

```bash
# カレントディレクトリに YYYYMMDD-HHMMSS.cerinal を出力します
cerinal <ファイルパス>

# 出力ファイル名を指定する場合
cerinal <ファイルパス> -o <出力ファイル名.cerinal>
```

## ドキュメント

- [SPEC.md](./docs/SPEC.md) — `.cerinal`バイナリ仕様書
- [THREAT_MODEL.md](./docs/THREAT_MODEL.md) — 脅威モデル
