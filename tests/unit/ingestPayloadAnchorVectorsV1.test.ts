// Core-generated payload-anchor vectors (tests/unit/fixtures/ingest-payload-anchor-v1, shared
// byte-for-byte with the Python SDK). Every positive value below was produced by Core.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { decryptLedgerMessageV1, parseLedgerMessageV1 } from "../../src/profiles/ingest/ledgerDecryptV1.js";
import {
  CORE_IGNORE_HASH_KEYS_V1,
  canonicalEnvelopeV1,
  computeCoreAnchorHashV1,
  computeCorePayloadCommitmentV1,
  computeEnvelopePayloadHashV1,
  coreCanonicalStringifyV1,
  parseMerkleAnchorEnvelopeV2,
} from "../../src/profiles/ingest/payloadAnchorV1.js";

const dir = new URL("fixtures/ingest-payload-anchor-v1/", import.meta.url);
const load = (name: string) => JSON.parse(readFileSync(new URL(name, dir), "utf8")) as Record<string, any>;
const hex = (value: string) => Uint8Array.from(Buffer.from(value, "hex"));
const utf8 = (value: string) => new TextEncoder().encode(value);

describe("payload-anchor fixtures", () => {
  it("match provenance digests", () => {
    const provenance = load("provenance.json");
    for (const [name, entry] of Object.entries<any>(provenance.files)) {
      const digest = createHash("sha256").update(readFileSync(new URL(name, dir))).digest("hex");
      expect(digest, name).toBe(entry.sha256);
    }
  });

  it("pins Core's ignored-key list", () => {
    expect(CORE_IGNORE_HASH_KEYS_V1).toEqual(load("payload_hash.json").ignore_hash_keys);
    expect(CORE_IGNORE_HASH_KEYS_V1).toEqual(load("canonical_hazards.json").ignore_hash_keys);
  });
});

describe("Core canonical JSON", () => {
  const nonJson: Record<string, "equal" | "throws"> = {
    neg_zero_js: "equal", top_level_string: "equal", undefined_in_object: "throws", undefined_in_array: "throws",
    undefined_top: "throws", bigint: "throws", buffer: "throws", function: "throws", symbol: "throws",
    circular: "throws", shared_reference_not_circular: "throws", date_object: "throws", non_finite: "throws",
  };
  const build: Record<string, () => unknown> = {
    neg_zero_js: () => ({ z: -0 }), top_level_string: () => "abc", undefined_in_object: () => ({ a: undefined, b: 1 }),
    undefined_in_array: () => [1, undefined, 2], undefined_top: () => undefined, bigint: () => ({ n: 10n }),
    buffer: () => ({ b: Buffer.from("hi") }), function: () => ({ f() {} }), symbol: () => ({ s: Symbol("x") }),
    circular: () => { const o: Record<string, unknown> = { a: 1 }; o.self = o; return o; },
    shared_reference_not_circular: () => { const s = { x: 1 }; return { a: s, b: s }; },
    date_object: () => ({ d: new Date("2026-01-01T00:00:00.000Z") }), non_finite: () => ({ a: Number.NaN }),
  };
  for (const entry of load("canonical_stringify.json").cases) {
    it(entry.id, () => {
      if (entry.input_json_text !== undefined) {
        expect(coreCanonicalStringifyV1(JSON.parse(entry.input_json_text))).toBe(entry.canonical);
        return;
      }
      const rule = nonJson[entry.id];
      expect(rule, `unclassified case ${entry.id}`).toBeDefined();
      const value = build[entry.id]?.();
      if (rule === "equal") expect(coreCanonicalStringifyV1(value)).toBe(entry.canonical);
      else expect(() => coreCanonicalStringifyV1(value)).toThrow(TypeError);
    });
  }
});

describe("Core payload_hash and anchor_hash", () => {
  for (const entry of load("payload_hash.json").cases) {
    it(entry.id, () => {
      const input = entry.input;
      const value = input.payload_json_text !== undefined ? JSON.parse(input.payload_json_text)
        : input.payload_json !== undefined ? input.payload_json : input.payload;
      const result = computeCorePayloadCommitmentV1(value);
      if (!entry.reachable_via_http) {
        // In-memory undefined: not expressible in JSON, so the JSON form differs from what Core hashed.
        expect(result.status === "computed" && result.payload_hash === entry.expected.payload_hash).toBe(false);
        return;
      }
      if (typeof value !== "object" || Object.hasOwn(value, "payload")) {
        expect(result.status).toBe("not_computable");
        return;
      }
      expect(result).toMatchObject({ status: "computed", payload_hash: entry.expected.payload_hash,
        payload_bytes: entry.expected.payload_bytes });
      const basis = entry.anchor_hash_basis;
      expect(computeCoreAnchorHashV1(basis)).toBe(entry.expected.anchor_hash);
    });
  }

  it("reports the ignored-key paths of the minimal receipt", () => {
    const entry = load("payload_hash.json").cases.find((c: any) => c.id === "receipt_minimal");
    const result = computeCorePayloadCommitmentV1(entry.input.payload_json);
    expect(result.status === "computed" && result.excluded_paths).toEqual(["$.evidence.idempotency_key"]);
  });

  it("reports ignored keys at every depth in canonical order", () => {
    const entry = load("payload_hash.json").cases.find((c: any) => c.id === "receipt_metadata_ignored_keys");
    const result = computeCorePayloadCommitmentV1(entry.input.payload_json);
    expect(result.status === "computed" && result.excluded_paths).toEqual([
      "$.evidence.idempotency_key", "$.metadata.host", "$.metadata.id", "$.metadata.list[0].id",
      "$.metadata.list[1]._ts", "$.metadata.memo", "$.metadata.nested.created_at",
      "$.metadata.nested.deeper.message_id", "$.metadata.nested.deeper.sequence_number",
      "$.metadata.nested.idempotency_key", "$.metadata.status", "$.metadata.timestamp",
    ]);
  });
});

describe("cross-language hazards", () => {
  for (const entry of load("canonical_hazards.json").cases) {
    it(entry.id, () => {
      const value = JSON.parse(entry.input_json_text);
      const result = computeCorePayloadCommitmentV1(value);
      if (entry.sdk_expect === "not_computable") {
        expect(result.status).toBe("not_computable");
        return;
      }
      expect(coreCanonicalStringifyV1(value)).toBe(entry.canonical);
      expect(result).toMatchObject({ status: "computed", payload_hash: entry.core.payload_hash,
        payload_bytes: entry.core.payload_bytes });
      expect(computeCoreAnchorHashV1({ hedera_network: entry.core.hedera_network, proof_date: entry.core.proof_date,
        domain: entry.core.domain_effective, payload_type: entry.core.payload_type, payload_hash: entry.core.payload_hash }))
        .toBe(entry.core.anchor_hash);
    });
  }
});

describe("anchor event envelope v2", () => {
  for (const entry of load("anchor_hash.json").cases) {
    it(entry.id, () => {
      const parsed = parseMerkleAnchorEnvelopeV2(entry.expected.envelope);
      expect(parsed.status).toBe("ok");
      if (parsed.status !== "ok") return;
      expect(computeEnvelopePayloadHashV1(parsed.envelope)).toBe(entry.expected.envelope_payload_hash_field);
      const row = entry.anchor_request_row;
      expect(computeCoreAnchorHashV1({ hedera_network: row.hedera_network, proof_date: row.proof_date,
        domain: row.domain, payload_type: row.payload_type, payload_hash: row.payload_hash })).toBe(entry.expected.anchor_hash);
      expect(canonicalEnvelopeV1(parseMerkleAnchorEnvelopeV2(JSON.parse(entry.expected.hcs_plaintext_utf8)).envelope as never))
        .toBe(canonicalEnvelopeV1(parsed.envelope));
    });
  }

  const negatives = load("negative.json").cases;
  for (const id of ["envelope_version_1", "envelope_version_3", "envelope_wrong_name", "envelope_unknown_field"]) {
    it(`${id} is unsupported`, () => {
      const entry = negatives.find((c: any) => c.id === id);
      expect(parseMerkleAnchorEnvelopeV2(JSON.parse(entry.envelope_plaintext_utf8)).status).toBe("unsupported_envelope");
    });
  }
  it("a tampered payload_hash parses and contradicts the anchor recompute", () => {
    const entry = negatives.find((c: any) => c.id === "envelope_payload_tampered_payload_hash");
    const parsed = parseMerkleAnchorEnvelopeV2(JSON.parse(entry.envelope_plaintext_utf8));
    expect(parsed.status).toBe("ok");
    if (parsed.status !== "ok") return;
    const p = parsed.envelope.payload;
    const recomputed = computeCoreAnchorHashV1({ hedera_network: p.hedera_network, proof_date: p.proof_date.slice(0, 10),
      domain: p.domain, payload_type: p.payload_type, payload_hash: p.payload_hash });
    expect(recomputed).toBe(entry.recomputed_anchor_hash_from_envelope);
    expect(recomputed).not.toBe(p.anchor_hash);
  });
  for (const entry of negatives.filter((c: any) => c.id.startsWith("envelope_truncated_"))) {
    it(`${entry.id} is not JSON`, () => expect(() => JSON.parse(entry.envelope_plaintext_utf8)).toThrow());
  }
});

describe("local ledger decryption", () => {
  for (const entry of load("local_decrypt.json").cases) {
    it(entry.id, async () => {
      const result = await decryptLedgerMessageV1(utf8(entry.message_utf8), hex(entry.key_hex));
      if (entry.expect === "invalid_encoding") {
        expect(result.status).toBe("invalid_encoding");
        return;
      }
      if (entry.expect === "decrypt_failed") {
        expect(result.status).toBe("decrypt_failed");
        return;
      }
      expect(result.status).toBe("decrypted");
      if (result.status !== "decrypted") return;
      const text = new TextDecoder().decode(result.plaintext);
      if (entry.expect === "decrypt_ok") {
        expect(coreCanonicalStringifyV1(JSON.parse(text))).toBe(entry.core_decrypt_plaintext_canonical);
        expect(parseMerkleAnchorEnvelopeV2(JSON.parse(text)).status).toBe("ok");
      } else if (entry.expect === "unsupported_envelope") {
        let parsed: unknown = null;
        try { parsed = JSON.parse(text); } catch { parsed = null; }
        expect(parseMerkleAnchorEnvelopeV2(parsed).status).toBe("unsupported_envelope");
      } else {
        expect(entry.expect).toBe("conflict");
        expect(parseMerkleAnchorEnvelopeV2(JSON.parse(text)).status).toBe("ok");
      }
    });
  }

  it("rejects a key that is not 32 bytes", async () => {
    const entry = load("local_decrypt.json").cases[0];
    expect((await decryptLedgerMessageV1(utf8(entry.message_utf8), new Uint8Array(16))).status).toBe("invalid_key");
  });

  it("requires canonical base64 ciphertext", () => {
    const entry = load("local_decrypt.json").cases[0];
    const message = JSON.parse(entry.message_utf8);
    expect(parseLedgerMessageV1(utf8(JSON.stringify({ ...message, ciphertext: `${message.ciphertext}\n` }))).status)
      .toBe("invalid_encoding");
  });
});

// String fields follow ECMAScript rules in both SDKs: ASCII digits, UTF-16 length, String.prototype.trim.
describe("envelope string rules", () => {
  const base = load("chain.json").envelope;
  const variant = (edit: (envelope: any) => void) => {
    const envelope = structuredClone(base);
    edit(envelope);
    return parseMerkleAnchorEnvelopeV2(envelope).status;
  };
  it.each([
    ["non-ASCII digits in _ts", (e: any) => { e._ts = `\u0662${e._ts.slice(1)}`; }, "unsupported_envelope"],
    ["leading U+FEFF", (e: any) => { e.payload.status = "\ufeffpublishing"; }, "unsupported_envelope"],
    ["leading U+001C (not trimmed)", (e: any) => { e.payload.status = "\u001cpublishing"; }, "ok"],
    ["trailing U+0085 (not trimmed)", (e: any) => { e.payload.anchor_kind = "custom\u0085"; }, "ok"],
    ["200 astral characters (400 code units)", (e: any) => { e.payload.domain = "\u{1F600}".repeat(200); }, "unsupported_envelope"],
  ])("%s", (_name, edit, expected) => {
    expect(variant(edit)).toBe(expected);
  });
});
