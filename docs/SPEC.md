# Cerinalock フォーマット仕様書v1

## 1. バイナリレイアウト概要

複数バイト整数は特記がない限りすべてビッグエンディアン（符号なし）です。

```text
+-----------------------------------+
| プレアンブル (17バイト固定)        |
+-----------------------------------+
| 平文ヘッダ (header_lenバイト)      |  <- 決定論的CBORマップ
+-----------------------------------+
| 暗号化チャンク列                   |  <- 1つ以上のAEAD認証付きチャンク
+-----------------------------------+
```

### 1.1 プレアンブル（17バイト）

| オフセット | サイズ | フィールド | 値 / 説明 |
| ---: | ---: | :--- | :--- |
| `0` | 8 | `magic` | ASCII`"CERINAL\0"`（`43 45 52 49 4E 41 4C 00`） |
| `8` | 2 | `version` | `0x0001`（`uint16 BE`） |
| `10` | 2 | `flags` | ビットフラグ（`uint16 BE`）: `0x0002` = `FLAG_PADDED`（未知ビットは拒否） |
| `12` | 1 | `cipher_suite` | `0x01` = `CERINAL-SUITE-1`（`XChaCha20-Poly1305` + `HKDF-SHA256` + `SHA-256`） |
| `13` | 4 | `header_length` | 平文ヘッダのバイト長（`uint32 BE`、`1 <= header_length <= 1_048_576`） |

### 1.2 ヘッダハッシュ

```text
header_hash = SHA-256(preamble_bytes || header_bytes)   // 32バイト
```

`header_hash`はプレアンブルと平文ヘッダ全体を全チャンクのAADに含めます。プレアンブルやヘッダの1ビットでも改ざんされると全チャンクの復号・認証に失敗します。

---

## 2. 平文ヘッダ（決定論的CBOR）

ヘッダは決定論的CBORマップ（整数キーの厳密昇順・確定長のみ・最短整数表現・重複キー禁止・末尾余剰バイト禁止）で符号化します。

| キー | 名前 | 型 | 説明 |
| ---: | :--- | :--- | :--- |
| `1` | `file_id` | `bstr(16)` | 暗号論的乱数による文書ごとのコンテナ識別子 |
| `2` | `chunk_size` | `uint` | チャンクあたりの平文バイト長（既定`65536`、最小`1024`、最大`16_777_216`） |
| `3` | `base_nonce` | `bstr(15)` | STREAMチャンクnonce用のランダム基底プレフィックス |
| `4` | `recipients` | `array<map>` | 受信者スロット配列（現行の暗号化出力はスロット`0x03`を1件のみ格納） |
| `5` | `padding_block` | `uint` | パディング境界バイト数（既定`4096` = 4 KiB、上限`1_048_576`） |

### 2.1 受信者スロット種別`0x03` — 耐量子ハイブリッド（`X25519 + ML-KEM-768`, FIPS 203）

| キー | 名前 | 型 | 制約 |
| ---: | :--- | :--- | :--- |
| `1` | `type` | `uint` | `3`（`0x03`） |
| `2` | `recipient_fp` | `bstr(16)` | `SHA-256("cerinal-v1-pq-fp" \|\| x25519_pub \|\| mlkem768_pub)[0..16]` |
| `3` | `ephemeral_pub` | `bstr(32)` | 文書ごとに新規生成する一時`X25519`公開鍵 |
| `4` | `mlkem_ct` | `bstr(1088)` | `ML-KEM-768`カプセル化暗号文 |
| `5` | `nonce` | `bstr(24)` | ランダム24バイト`XChaCha20-Poly1305`nonce |
| `6` | `wrapped_dek` | `bstr(48)` | AEAD暗号文（32バイト`DEK` + 16バイトPoly1305タグ） |

鍵合意・カプセル化・ラップ式:

```text
x25519_shared = X25519(ephemeral_priv, x25519_pub)   // 全ゼロ共有秘密は拒否
(mlkem_ct, mlkem_shared) = ML-KEM-768.Encapsulate(mlkem768_pub)
ikm  = mlkem_shared || x25519_shared                 // 64バイト
info = "cerinal-v1-wrap-hybrid-pq" || ephemeral_pub || x25519_pub || SHA-256(mlkem768_pub) || SHA-256(mlkem_ct) || file_id
kek  = HKDF-SHA256(ikm=ikm, salt=file_id, info=info, len=32)
aad  = "cerinal-v1-wrap-hybrid-pq-aad" || recipient_fp || ephemeral_pub || SHA-256(mlkem_ct) || file_id
wrapped_dek = XChaCha20-Poly1305.Encrypt(key=kek, nonce=slot.nonce, plaintext=DEK, aad=aad)
```

---

## 3. 暗号化ペイロードストリーム（STREAM構成）

### 3.1 内部平文ストリーム

```text
+-----------------------------------+
| manifest_length (4 B, uint32 BE)  |
+-----------------------------------+
| manifest JSON (UTF-8)             |
+-----------------------------------+
| ファイル本体バイト列              |
+-----------------------------------+
| ランダムパディング (4 KiB境界)    |  <- FLAG_PADDEDがONの場合
+-----------------------------------+
```

#### マニフェストJSONスキーマ

```json
{
  "v": 1,
  "createdAt": "2026-12-25T05:00:00.000Z",
  "paddingBytes": 0,
  "entries": [
    {
      "name": "contract.pdf",
      "mimeType": "application/pdf",
      "size": 123456
    }
  ]
}
```

### 3.2 チャンク鍵導出

```text
chunk_key = HKDF-SHA256(
  ikm  = DEK,
  salt = file_id,
  info = "cerinal-v1-chunk-key" || header_hash,
  len  = 32
)
```

### 3.3 チャンクフレーミングおよびNonce / AAD構成

内部平文ストリームは`chunk_size`バイト以下ごとに分割します（空ファイルでも最低1チャンク）。チャンクインデックス`i`（0始まりの`uint64 BE`）について:

- `is_final`: 最終チャンクなら`0x01`、それ以外は`0x00`
- `nonce`（24バイト）: `base_nonce (15 B) || uint64BE(i) (8 B) || is_final (1 B)`
- `aad`（45バイト）: `header_hash (32 B) || uint64BE(i) (8 B) || is_final (1 B) || uint32BE(plaintext.length) (4 B)`
- `ct = XChaCha20-Poly1305.Encrypt(key=chunk_key, nonce=nonce, plaintext=chunk_pt, aad=aad)`（長さ = `plaintext.length + 16`）

ワイヤ形式:

```text
+-----------------------------------+
| ct_length (4 B, uint32 BE)        |  <- == plaintext.length + 16
+-----------------------------------+
| ciphertext + poly1305 tag         |
+-----------------------------------+
```

デコーダの検証要件:
- `16 <= ct_length <= chunk_size + 16`であること。
- チャンクインデックスが0から1ずつ厳密に増加すること。
- `is_final = 0x01`は最終チャンクでのみ1回だけ現れること。
- 最終チャンク以降の余剰バイトは拒否すること。

---

## 4. 鍵表現形式と保管場所

| 鍵種別 | プレフィックス | 長さ | 保管場所 |
| :--- | :--- | ---: | :--- |
| `X25519`公開鍵 | `cerinal-pub-x25519:<base64url>` | 32バイト | クライアント定数（暗号化専用） |
| `ML-KEM-768`公開鍵 | `cerinal-pub-mlkem768:<base64url>` | 1,184バイト | クライアント定数（暗号化専用） |
| `X25519`秘密鍵 | `cerinal-sec-x25519:<base64url>` | 32バイト | サーバー側のシークレット管理領域のみ |
| `ML-KEM-768`秘密鍵 | `cerinal-sec-mlkem768:<base64url>` | 2,400バイト | サーバー側のシークレット管理領域のみ |

---

## 5. 出力ファイル名規則

- 暗号化時のデフォルト出力名は`YYYYMMDD-HHMMSS.cerinal`。
- 元のファイル名・拡張子・MIMEタイプは暗号化マニフェスト内に隔離され、復号時に元のファイル名・拡張子で復元されます。

---

## 6. セキュリティ上限一覧

| 項目 | 上限値 / 範囲 | 目的 |
| :--- | ---: | :--- |
| 最大`header_length` | `1 MiB` | ヘッダ解析によるメモリ枯渇防止 |
| 格納エントリ数（復号側） | `1`固定 | 細工ファイルによる大量自動ダウンロード防止 |
| `chunk_size`範囲 | `1 KiB .. 16 MiB` | チャンク単位のメモリ確保量制限 |
| 最大`manifest_length` | `4 MiB` | マニフェスト解析DoS防止 |
| 最大`padding_block` | `1 MiB` | 意図しないファイル肥大化の防止 |
