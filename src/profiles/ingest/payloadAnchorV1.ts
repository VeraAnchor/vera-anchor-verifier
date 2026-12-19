/**
 * Core payload-anchor primitives for Ingest receipts (browser-safe: no Buffer, no node:*).
 *
 * Reproduces Core's anchor commitments over JSON values only:
 * - canonical JSON: object keys sorted by UTF-16 code units, ECMAScript number rendering,
 *   JSON.stringify string escaping;
 * - payload_hash = SHA3-512(canonical(strip(receipt))), strip removing CORE_IGNORE_HASH_KEYS_V1
 *   recursively;
 * - anchor_hash = SHA3-512(canonical({kind, hedera_network, proof_date, domain, payload_type, payload_hash}));
 * - the anchor event envelope (schema core:merkleAnchorEventEnvelope, version 2 only).
 *
 * Claim boundary: Core's default hashing limits are assumed (256 KiB input, strip depth 20,
 * 20000 keys, 5000 array elements). Input beyond them is reported as not computable, never
 * hashed with truncation. Keys removed by the ignored-key rule and payload_bytes are not
 * covered by payload_hash.
 */
import { sha3_512Hex } from "../../crypto/sha3.js";
import { utf8Bytes, utf8Length } from "../../internal/bytesV1.js";

/** Core's ignored-key list, in Core's order. Keys with these names are removed at every depth. */
export const CORE_IGNORE_HASH_KEYS_V1: readonly string[] = Object.freeze([
  "data_hash", "created_at", "updated_at", "deleted_at", "status", "timestamp", "captured_at", "host",
  "hts_transaction_id", "hcs_transaction_id", "hcs_topic_id", "verified_on_mirror", "mirror_verified_at",
  "payer_account_id", "valid_start_timestamp", "consensus_timestamp", "sequence_number", "message_id",
  "id", "batch_group_id", "idempotency_key", "memo", "_ts", "traceId", "requestId", "_entity_id",
  "matrix_path", "output_directory", "_input_object",
]);

/** Core default hashing limits (assumed; environment overrides are not modelled). */
export const CORE_HASH_LIMITS_V1 = Object.freeze({
  max_input_bytes: 256 * 1024,
  max_strip_depth: 20,
  max_strip_keys: 20_000,
  max_strip_array_length: 5_000,
});

export const MERKLE_ANCHOR_ENVELOPE_SCHEMA = "core:merkleAnchorEventEnvelope";
export const MERKLE_ANCHOR_ENVELOPE_VERSION = 2;

const IGNORED = new Set(CORE_IGNORE_HASH_KEYS_V1);
const HASH = /^[0-9a-f]{128}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const YMD = /^\d{4}-\d{2}-\d{2}$/;
const ISO_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const PATH_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_NESTING = 256;

type JsonObject = Readonly<Record<string, unknown>>;

function plainObject(value: unknown): value is JsonObject {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** UTF-16 code-unit order, as Array.prototype.sort() orders strings. */
function sortedKeys(value: JsonObject): string[] {
  return Object.keys(value).sort();
}

/**
 * Core canonical JSON over JSON values only (null, boolean, finite number, string, dense array,
 * plain object). Throws TypeError for anything else, including repeated references.
 */
export function coreCanonicalStringifyV1(value: unknown): string {
  const active = new Set<object>();
  const walk = (x: unknown, depth: number): string => {
    if (depth > MAX_NESTING) throw new TypeError("Canonical JSON nesting limit exceeded");
    if (x === null || typeof x === "boolean" || typeof x === "string") return JSON.stringify(x);
    if (typeof x === "number") {
      if (!Number.isFinite(x)) throw new TypeError("Canonical JSON requires finite numbers");
      return JSON.stringify(x);
    }
    if (typeof x !== "object") throw new TypeError("Canonical JSON accepts JSON values only");
    if (active.has(x)) throw new TypeError("Canonical JSON rejects repeated references");
    active.add(x);
    let out: string;
    if (Array.isArray(x)) {
      const parts: string[] = [];
      for (let i = 0; i < x.length; i++) {
        if (!Object.hasOwn(x, i)) throw new TypeError("Canonical JSON rejects sparse arrays");
        parts.push(walk(x[i], depth + 1));
      }
      out = `[${parts.join(",")}]`;
    } else if (plainObject(x)) {
      out = `{${sortedKeys(x).map((key) => `${JSON.stringify(key)}:${walk(x[key], depth + 1)}`).join(",")}}`;
    } else {
      throw new TypeError("Canonical JSON accepts plain objects only");
    }
    return out;
  };
  return walk(value, 0);
}

/** JSON path of a key, for reporting: $.name, $["other key"], $.list[0]. */
function childPath(parent: string, key: string): string {
  return PATH_KEY.test(key) ? `${parent}.${key}` : `${parent}[${JSON.stringify(key)}]`;
}

class LimitExceeded extends Error {}

/**
 * Core's stripIgnoredKeys under default limits, plus the path of each removed key.
 * Throws LimitExceeded where Core would truncate.
 */
function stripWithPaths(value: unknown, paths: string[]): unknown {
  let keys = 0;
  const walk = (x: unknown, depth: number, where: string): unknown => {
    if (x === null) return x;
    if (depth > CORE_HASH_LIMITS_V1.max_strip_depth) throw new LimitExceeded("depth");
    if (Array.isArray(x)) {
      if (x.length > CORE_HASH_LIMITS_V1.max_strip_array_length) throw new LimitExceeded("array");
      return x.map((item, i) => walk(item, depth + 1, `${where}[${i}]`));
    }
    if (typeof x === "object") {
      const row = x as JsonObject;
      const out: Record<string, unknown> = {};
      for (const key of sortedKeys(row)) {
        keys += 1;
        if (keys > CORE_HASH_LIMITS_V1.max_strip_keys) throw new LimitExceeded("keys");
        if (IGNORED.has(key)) {
          paths.push(childPath(where, key));
          continue;
        }
        // Core strips into a plain object literal, where "__proto__" cannot be an own key.
        if (key === "__proto__") throw new LimitExceeded("key");
        out[key] = walk(row[key], depth + 1, childPath(where, key));
      }
      return out;
    }
    return x;
  };
  return walk(value, 0, "$");
}

function sha3Text(text: string): string {
  return sha3_512Hex(utf8Bytes(text));
}

export type CorePayloadCommitmentV1 =
  | Readonly<{
      status: "computed";
      reason_code: null;
      payload_hash: string;
      payload_bytes: number;
      /** JSON paths of keys excluded by the ignored-key rule, in canonical order. */
      excluded_paths: readonly string[];
    }>
  | Readonly<{ status: "not_computable"; reason_code: string }>;

function notComputable(reason_code: string): CorePayloadCommitmentV1 {
  return Object.freeze({ status: "not_computable" as const, reason_code });
}

/**
 * Recompute Core's payload_hash and payload_bytes for an Ingest receipt anchored as
 * payload_json. The receipt must be a JSON object without a top-level `payload` key
 * (Core would commit only that subtree).
 */
export function computeCorePayloadCommitmentV1(receipt: unknown): CorePayloadCommitmentV1 {
  if (!plainObject(receipt)) return notComputable("INGEST_PAYLOAD_NOT_JSON_OBJECT");
  if (Object.hasOwn(receipt, "payload")) return notComputable("INGEST_PAYLOAD_TOP_LEVEL_PAYLOAD_KEY");
  let canonical: string;
  try {
    canonical = coreCanonicalStringifyV1(receipt);
  } catch {
    return notComputable("INGEST_PAYLOAD_NOT_JSON");
  }
  const payload_bytes = utf8Length(canonical);
  if (payload_bytes > CORE_HASH_LIMITS_V1.max_input_bytes) return notComputable("INGEST_PAYLOAD_HASH_LIMIT_EXCEEDED");
  const paths: string[] = [];
  let stripped: unknown;
  try {
    stripped = stripWithPaths(receipt, paths);
  } catch (error) {
    if (error instanceof LimitExceeded) {
      return notComputable(error.message === "key" ? "INGEST_PAYLOAD_UNSUPPORTED_KEY" : "INGEST_PAYLOAD_HASH_LIMIT_EXCEEDED");
    }
    throw error;
  }
  return Object.freeze({
    status: "computed" as const,
    reason_code: null,
    payload_hash: sha3Text(coreCanonicalStringifyV1(stripped)),
    payload_bytes,
    excluded_paths: Object.freeze(paths),
  });
}

export type CoreAnchorHashBasisV1 = Readonly<{
  hedera_network: "mainnet" | "testnet";
  /** YYYY-MM-DD */
  proof_date: string;
  /** Core's effective (tenant-scoped) domain. */
  domain: string;
  payload_type: string;
  payload_hash: string;
}>;

/** Core's anchor_hash for a payload anchor. The basis contains no ignored key. */
export function computeCoreAnchorHashV1(basis: CoreAnchorHashBasisV1): string {
  if (!basis || (basis.hedera_network !== "mainnet" && basis.hedera_network !== "testnet") ||
    typeof basis.proof_date !== "string" || !YMD.test(basis.proof_date) ||
    typeof basis.domain !== "string" || typeof basis.payload_type !== "string" ||
    typeof basis.payload_hash !== "string" || !HASH.test(basis.payload_hash)) {
    throw new TypeError("Invalid anchor hash basis");
  }
  return sha3Text(coreCanonicalStringifyV1({
    kind: "merkle_payload_anchor",
    hedera_network: basis.hedera_network,
    proof_date: basis.proof_date,
    domain: basis.domain,
    payload_type: basis.payload_type,
    payload_hash: basis.payload_hash,
  }));
}

export type MerkleAnchorEnvelopeV2 = Readonly<{
  _schema: Readonly<{ name: typeof MERKLE_ANCHOR_ENVELOPE_SCHEMA; version: 2 }>;
  _type: "merkle_payload_anchor";
  _entity_id: string;
  _ts: string;
  payload: Readonly<{
    event: "merkle_payload_anchor";
    anchor_kind: string;
    proof_date: string;
    domain: string;
    hedera_network: "mainnet" | "testnet";
    payload_type: string;
    payload_hash: string;
    payload_bytes: number;
    anchor_hash: string;
    leaf_id: string | null;
    leaf_hash: string | null;
    status: string;
    hash: string;
  }>;
}>;

export type MerkleAnchorEnvelopeV2Parse =
  | Readonly<{ status: "ok"; reason_code: null; envelope: MerkleAnchorEnvelopeV2 }>
  | Readonly<{ status: "unsupported_envelope"; reason_code: string; envelope: null }>;

const ENVELOPE_KEYS = ["_schema", "_type", "_entity_id", "_ts", "payload"];
const PAYLOAD_KEYS = ["event", "anchor_kind", "proof_date", "domain", "hedera_network", "payload_type",
  "payload_hash", "payload_bytes", "anchor_hash", "leaf_id", "leaf_hash", "status", "hash"];

function exactKeys(value: JsonObject, keys: readonly string[]): boolean {
  const actual = Object.keys(value);
  return actual.length === keys.length && actual.every((key) => keys.includes(key));
}

function text(value: unknown, max = 512): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max && value.trim() === value;
}

/**
 * Strict parse of a payload-anchor event envelope: schema name core:merkleAnchorEventEnvelope,
 * version 2, exact field set at both levels. Anything else is unsupported, never a mismatch.
 */
export function parseMerkleAnchorEnvelopeV2(value: unknown): MerkleAnchorEnvelopeV2Parse {
  const unsupported = (reason_code: string): MerkleAnchorEnvelopeV2Parse =>
    Object.freeze({ status: "unsupported_envelope" as const, reason_code, envelope: null });
  if (!plainObject(value) || !plainObject(value._schema)) return unsupported("INGEST_ENVELOPE_MALFORMED");
  const schema = value._schema;
  if (!exactKeys(schema, ["name", "version"]) || schema.name !== MERKLE_ANCHOR_ENVELOPE_SCHEMA) {
    return unsupported("INGEST_ENVELOPE_SCHEMA_UNSUPPORTED");
  }
  if (schema.version !== MERKLE_ANCHOR_ENVELOPE_VERSION) return unsupported("INGEST_ENVELOPE_VERSION_UNSUPPORTED");
  if (!exactKeys(value, ENVELOPE_KEYS) || !plainObject(value.payload) || !exactKeys(value.payload, PAYLOAD_KEYS)) {
    return unsupported("INGEST_ENVELOPE_FIELDS_UNSUPPORTED");
  }
  const p = value.payload;
  const nullableHash = (x: unknown) => x === null || (typeof x === "string" && HASH.test(x));
  const valid = value._type === "merkle_payload_anchor" && p.event === "merkle_payload_anchor" &&
    text(value._entity_id) && typeof value._ts === "string" && ISO_MS.test(value._ts) &&
    text(p.anchor_kind, 32) && typeof p.proof_date === "string" && ISO_MS.test(p.proof_date) &&
    text(p.domain, 256) && (p.hedera_network === "mainnet" || p.hedera_network === "testnet") &&
    text(p.payload_type, 64) && typeof p.payload_hash === "string" && HASH.test(p.payload_hash) &&
    Number.isSafeInteger(p.payload_bytes) && (p.payload_bytes as number) >= 0 &&
    typeof p.anchor_hash === "string" && HASH.test(p.anchor_hash) &&
    (p.leaf_id === null || (typeof p.leaf_id === "string" && UUID.test(p.leaf_id))) && nullableHash(p.leaf_hash) &&
    text(p.status, 32) && typeof p.hash === "string" && HASH.test(p.hash);
  if (!valid) return unsupported("INGEST_ENVELOPE_FIELDS_UNSUPPORTED");
  return Object.freeze({ status: "ok" as const, reason_code: null, envelope: value as unknown as MerkleAnchorEnvelopeV2 });
}

/**
 * Core's envelope payload.hash: the deterministic hash of the envelope's pre-hash payload
 * (Core hashes only the payload subtree; `status` is an ignored key).
 */
export function computeEnvelopePayloadHashV1(envelope: MerkleAnchorEnvelopeV2): string {
  const { hash: _hash, ...payload } = envelope.payload;
  void _hash;
  const paths: string[] = [];
  return sha3Text(coreCanonicalStringifyV1(stripWithPaths(payload, paths)));
}

/** Canonical form of a parsed envelope, for comparing two independently obtained envelopes. */
export function canonicalEnvelopeV1(envelope: MerkleAnchorEnvelopeV2): string {
  return coreCanonicalStringifyV1(envelope);
}
