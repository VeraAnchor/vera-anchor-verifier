/**
 * Local decryption of a Core anchor event message (browser-safe: WebCrypto only).
 *
 * Message bytes are JSON {"iv","tag","ciphertext"}: 12-byte IV as lowercase hex, 16-byte
 * AES-GCM tag as lowercase hex, ciphertext as canonical base64, no additional data.
 * A successful decrypt verifies the tag, so the plaintext is exactly the bytes encrypted
 * under the supplied key. Nothing here decides whether those bytes are on the ledger:
 * the caller binds the message bytes to an independent Mirror observation.
 */
import { base64ToBytes, bytesToBase64, concatBytes, hexToBytes } from "../../internal/bytesV1.js";

const IV_HEX = /^[0-9a-f]{24}$/;
const TAG_HEX = /^[0-9a-f]{32}$/;
const MAX_MESSAGE_BYTES = 256 * 1024;

export type LedgerMessageV1 = Readonly<{ iv: Uint8Array; tag: Uint8Array; ciphertext: Uint8Array }>;

export type LedgerMessageV1Parse =
  | Readonly<{ status: "ok"; reason_code: null; message: LedgerMessageV1 }>
  | Readonly<{ status: "invalid_encoding"; reason_code: string; message: null }>;

export type LedgerDecryptV1Result =
  | Readonly<{ status: "decrypted"; reason_code: null; plaintext: Uint8Array }>
  | Readonly<{ status: "invalid_encoding" | "invalid_key" | "decrypt_failed" | "unavailable"; reason_code: string; plaintext: null }>;

function invalid(reason_code: string): LedgerMessageV1Parse {
  return Object.freeze({ status: "invalid_encoding" as const, reason_code, message: null });
}

export function parseLedgerMessageV1(bytes: Uint8Array): LedgerMessageV1Parse {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > MAX_MESSAGE_BYTES) {
    return invalid("LEDGER_MESSAGE_SIZE_INVALID");
  }
  let row: unknown;
  try {
    row = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    return invalid("LEDGER_MESSAGE_NOT_JSON");
  }
  if (!row || typeof row !== "object" || Array.isArray(row)) return invalid("LEDGER_MESSAGE_NOT_OBJECT");
  const fields = row as Record<string, unknown>;
  const keys = Object.keys(fields);
  if (keys.length !== 3 || !["iv", "tag", "ciphertext"].every((key) => keys.includes(key))) {
    return invalid("LEDGER_MESSAGE_FIELDS_INVALID");
  }
  const { iv, tag, ciphertext } = fields;
  if (typeof iv !== "string" || !IV_HEX.test(iv)) return invalid("LEDGER_MESSAGE_IV_INVALID");
  if (typeof tag !== "string" || !TAG_HEX.test(tag)) return invalid("LEDGER_MESSAGE_TAG_INVALID");
  if (typeof ciphertext !== "string" || ciphertext.length === 0) return invalid("LEDGER_MESSAGE_CIPHERTEXT_INVALID");
  let body: Uint8Array;
  try {
    body = base64ToBytes(ciphertext);
  } catch {
    return invalid("LEDGER_MESSAGE_CIPHERTEXT_INVALID");
  }
  if (body.byteLength === 0 || bytesToBase64(body) !== ciphertext) return invalid("LEDGER_MESSAGE_CIPHERTEXT_INVALID");
  return Object.freeze({
    status: "ok" as const,
    reason_code: null,
    message: Object.freeze({ iv: hexToBytes(iv), tag: hexToBytes(tag), ciphertext: body }),
  });
}

function failed(status: "invalid_encoding" | "invalid_key" | "decrypt_failed" | "unavailable", reason_code: string): LedgerDecryptV1Result {
  return Object.freeze({ status, reason_code, plaintext: null });
}

/** AES-256-GCM decrypt with tag verification. `key` is the 32-byte raw data key. */
export async function decryptLedgerMessageV1(
  messageBytes: Uint8Array,
  key: Uint8Array,
): Promise<LedgerDecryptV1Result> {
  if (!(key instanceof Uint8Array) || key.byteLength !== 32) return failed("invalid_key", "LEDGER_KEY_INVALID");
  const parsed = parseLedgerMessageV1(messageBytes);
  if (parsed.status !== "ok") return failed("invalid_encoding", parsed.reason_code);
  const subtle = (globalThis as { crypto?: { subtle?: SubtleCrypto } }).crypto?.subtle;
  if (!subtle) return failed("unavailable", "LEDGER_DECRYPT_UNAVAILABLE");
  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await subtle.importKey("raw", new Uint8Array(key), { name: "AES-GCM" }, false, ["decrypt"]);
  } catch {
    return failed("unavailable", "LEDGER_DECRYPT_UNAVAILABLE");
  }
  try {
    const { iv, tag, ciphertext } = parsed.message;
    const plaintext = await subtle.decrypt(
      { name: "AES-GCM", iv: new Uint8Array(iv), tagLength: 128 },
      cryptoKey,
      new Uint8Array(concatBytes([ciphertext, tag])),
    );
    return Object.freeze({ status: "decrypted" as const, reason_code: null, plaintext: new Uint8Array(plaintext) });
  } catch {
    return failed("decrypt_failed", "LEDGER_DECRYPT_AUTHENTICATION_FAILED");
  }
}
