/**
 * Ingest payload-anchor checks for authorized Ingest triangulation (browser-safe).
 *
 * Chain: committed receipt (Core's stored payload_json) -> payload_hash / payload_bytes ->
 * anchor_hash -> anchor event envelope v2 -> HCS message (Mirror). Rules:
 * - a recompute that differs from Core's record or from the envelope is a contradiction (conflict);
 * - committed-receipt evidence that Core returns but that cannot be read or parsed is a source failure;
 * - a held (user-supplied) receipt is bound only when canonically identical to the committed receipt;
 *   explicit anchor references that differ from the chain are a source failure; anything else is unbound;
 * - unavailable evidence, an unsupported envelope, or an unavailable local decrypt is incomplete;
 * - the plaintext is independently corroborated only by local decryption of Mirror-bound bytes;
 *   Core's decryption is recorded as Core-attested.
 */
import type {
  HederaNetwork,
  VerificationFact,
  VerificationFinding,
  VerificationObservation,
  VerificationOutcome,
  VerificationSubject,
} from "../contracts/verification.js";
import { sha3_512Hex } from "../crypto/sha3.js";
import {
  CORE_HASH_LIMITS_V1,
  computeCoreAnchorHashV1,
  computeCorePayloadCommitmentV1,
  computeEnvelopePayloadHashV1,
  coreCanonicalStringifyV1,
  parseMerkleAnchorEnvelopeV2,
  type MerkleAnchorEnvelopeV2,
  type MerkleAnchorEnvelopeV2Parse,
} from "../profiles/ingest/payloadAnchorV1.js";
import {
  decryptLedgerMessageV1,
  type LedgerDecryptV1Result,
} from "../profiles/ingest/ledgerDecryptV1.js";
import { verifyIngestV1Receipt } from "../profiles/ingest/v1.js";
import type { AuthorizedAnchorRequestV1Result } from "../resolvers/coreAnchorRequestV1.js";
import type { AuthorizedHcsEvidenceV1 } from "../resolvers/coreAuthorizedV1.js";
import type { HederaMessageObservationV1 } from "../resolvers/hederaMirrorV1.js";

export const INGEST_PAYLOAD_ANCHOR_PROFILE = "core-payload-anchor-v1";
export const INGEST_PAYLOAD_TYPE = "ingest_receipt_v1";
const MAX_LISTED_PATHS = 200;

export const INGEST_PAYLOAD_ANCHOR_CHECKS = Object.freeze({
  committed_receipt: "ingest.payload_anchor.committed_receipt",
  payload_hash: "triangulation.ingest_payload_anchor.payload_hash",
  payload_bytes: "triangulation.ingest_payload_anchor.payload_bytes",
  anchor_hash: "triangulation.ingest_payload_anchor.anchor_hash",
  envelope: "triangulation.ingest_payload_anchor.envelope",
  ledger_metadata: "triangulation.ingest_payload_anchor.ledger_metadata",
  ledger_decrypt: "ingest.payload_anchor.ledger_decrypt",
  held_receipt: "ingest.payload_anchor.held_receipt",
  commitment_boundary: "ingest.payload_anchor.commitment_boundary",
});

/** Checks that must pass for a complete chain; ledger_decrypt may also be skipped. */
export const INGEST_PAYLOAD_ANCHOR_REQUIRED = Object.freeze([
  INGEST_PAYLOAD_ANCHOR_CHECKS.committed_receipt,
  INGEST_PAYLOAD_ANCHOR_CHECKS.payload_hash,
  INGEST_PAYLOAD_ANCHOR_CHECKS.payload_bytes,
  INGEST_PAYLOAD_ANCHOR_CHECKS.anchor_hash,
  INGEST_PAYLOAD_ANCHOR_CHECKS.envelope,
  INGEST_PAYLOAD_ANCHOR_CHECKS.ledger_metadata,
]);

export const ANCHOR_OBSERVATION_ID = "ingest.core_anchor_request";
export const PAYLOAD_ANCHOR_OBSERVATION_ID = "ingest.payload_anchor";

export type IngestLedgerDecryptV1Input = Readonly<{
  /** Exact HCS message bytes as published (JSON {iv, tag, ciphertext}). */
  message: Uint8Array;
  /** 32-byte AES-256-GCM data key. */
  key: Uint8Array;
}>;

export type IngestPayloadAnchorV1Summary = Readonly<{
  profile: typeof INGEST_PAYLOAD_ANCHOR_PROFILE;
  anchor_request: AuthorizedAnchorRequestV1Result["status"];
  committed_receipt: "resolved" | "invalid" | "unsupported" | "unavailable";
  payload_commitment: "computed" | "not_computable" | "unavailable";
  envelope: "ok" | "unsupported_envelope";
  ledger_basis: "local_decrypt" | "core_attested" | "none";
  /**
   * mirror_bound: Mirror's own transaction record for Core's transaction id has the
   * consensus timestamp of the Mirror topic message, so Mirror ties that id to this
   * message. core_reported: the id is only Core's claim. none: Core reported no id.
   */
  transaction_binding: "mirror_bound" | "core_reported" | "none";
  ledger_decrypt:
    | "decrypted"
    | "not_requested"
    | "unbound"
    | LedgerDecryptV1Result["status"];
  held_receipt:
    | "not_supplied"
    | "bound"
    | "unbound"
    | "references_match"
    | "references_mismatch"
    | "self_inconsistent"
    | "invalid";
  claim_boundary: Readonly<{
    ignored_key_rule: "core-ignore-hash-keys-v1";
    excluded_paths: readonly string[];
    excluded_paths_truncated: boolean;
    payload_bytes_committed: false;
    hash_limits: "core-default";
  }> | null;
}>;

export type IngestPayloadAnchorV1Input = Readonly<{
  subject: VerificationSubject;
  network: HederaNetwork;
  anchor: AuthorizedAnchorRequestV1Result;
  /** Status of the committed receipt under the Ingest v1 receipt profile, before source-failure mapping. */
  committed_profile:
    | "resolved"
    | "unavailable"
    | "unsupported"
    | "invalid"
    | "conflict";
  core_evidence: AuthorizedHcsEvidenceV1 | null;
  mirror: HederaMessageObservationV1 | null;
  ledger_decrypt?: IngestLedgerDecryptV1Input;
  /** undefined: not supplied. */
  held_receipt?: unknown;
}>;

export type IngestPayloadAnchorV1Result = Readonly<{
  findings: readonly VerificationFinding[];
  observations: readonly VerificationObservation[];
  summary: IngestPayloadAnchorV1Summary;
  complete: boolean;
}>;

function finding(
  check_id: string,
  outcome: VerificationOutcome,
  reason_code: string | null,
  observation_ids: readonly string[] = [],
): VerificationFinding {
  return Object.freeze({
    check_id,
    outcome,
    reason_code,
    observation_ids: Object.freeze([...observation_ids]),
  });
}

function available(
  key: string,
  value: string | number | boolean,
): VerificationFact {
  return Object.freeze({ key, state: "available" as const, value });
}

function unavailable(key: string, reason_code: string): VerificationFact {
  return Object.freeze({ key, state: "unavailable" as const, reason_code });
}

function optional(
  key: string,
  value: string | number | null,
  reason: string,
): VerificationFact {
  return value === null ? unavailable(key, reason) : available(key, value);
}

function mirrorFact(
  mirror: HederaMessageObservationV1 | null,
  key: string,
): string | number | null {
  if (!mirror || mirror.status !== "resolved" || !mirror.observation)
    return null;
  const fact = mirror.observation.facts.find((entry) => entry.key === key);
  return fact &&
    fact.state === "available" &&
    (typeof fact.value === "string" || typeof fact.value === "number")
    ? fact.value
    : null;
}

/** Equal when every available pair agrees; null when no pair is available. */
function compare(
  pairs: readonly (readonly [unknown, unknown])[],
): boolean | null {
  const usable = pairs.filter(
    ([a, b]) => a !== null && a !== undefined && b !== null && b !== undefined,
  );
  if (!usable.length) return null;
  return usable.every(([a, b]) => a === b);
}

function canonicalOrNull(value: unknown): string | null {
  try {
    return coreCanonicalStringifyV1(value);
  } catch {
    return null;
  }
}

type LedgerOutcome = Readonly<{
  finding: VerificationFinding;
  status: IngestPayloadAnchorV1Summary["ledger_decrypt"];
  plaintext: Uint8Array | null;
}>;

async function ledgerDecrypt(
  input: IngestPayloadAnchorV1Input,
): Promise<LedgerOutcome> {
  const id = INGEST_PAYLOAD_ANCHOR_CHECKS.ledger_decrypt;
  const request = input.ledger_decrypt;
  if (!request) {
    return {
      finding: finding(id, "skipped", "LEDGER_DECRYPT_NOT_REQUESTED"),
      status: "not_requested",
      plaintext: null,
    };
  }
  if (!(request.message instanceof Uint8Array))
    throw new TypeError("ledger_decrypt.message must be Uint8Array");
  const digest = mirrorFact(input.mirror, "publication.message_sha3_512");
  const size = mirrorFact(input.mirror, "publication.message_bytes");
  if (digest === null || size === null) {
    return {
      finding: finding(
        id,
        "indeterminate",
        "LEDGER_MESSAGE_MIRROR_UNAVAILABLE",
      ),
      status: "unbound",
      plaintext: null,
    };
  }
  if (
    sha3_512Hex(request.message) !== digest ||
    request.message.byteLength !== size
  ) {
    return {
      finding: finding(id, "indeterminate", "LEDGER_MESSAGE_NOT_MIRROR_BYTES"),
      status: "unbound",
      plaintext: null,
    };
  }
  const result = await decryptLedgerMessageV1(request.message, request.key);
  if (result.status !== "decrypted") {
    return {
      finding: finding(id, "indeterminate", result.reason_code),
      status: result.status,
      plaintext: null,
    };
  }
  return {
    finding: finding(id, "pass", null, ["ingest.hedera_mirror"]),
    status: "decrypted",
    plaintext: result.plaintext,
  };
}

function parseLocalEnvelope(
  plaintext: Uint8Array,
): MerkleAnchorEnvelopeV2Parse {
  let value: unknown;
  try {
    value = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        plaintext,
      ),
    );
  } catch {
    return Object.freeze({
      status: "unsupported_envelope" as const,
      reason_code: "INGEST_ENVELOPE_NOT_JSON",
      envelope: null,
    });
  }
  return parseMerkleAnchorEnvelopeV2(value);
}

function envelopeMatchesRecord(
  envelope: MerkleAnchorEnvelopeV2,
  input: IngestPayloadAnchorV1Input,
): boolean {
  const row = input.anchor.anchor_request;
  if (!row) return false;
  const p = envelope.payload;
  return (
    envelope._entity_id === `${row.id}:${row.proof_date}` &&
    p.proof_date === `${row.proof_date}T00:00:00.000Z` &&
    p.domain === row.domain &&
    p.hedera_network === input.network &&
    p.payload_type === row.payload_type &&
    p.anchor_kind === row.anchor_kind &&
    p.leaf_id === row.leaf_id &&
    p.leaf_hash === row.leaf_hash &&
    computeEnvelopePayloadHashV1(envelope) === p.hash
  );
}

type HeldOutcome = Readonly<{
  finding: VerificationFinding;
  status: IngestPayloadAnchorV1Summary["held_receipt"];
}>;

function heldReceipt(
  input: IngestPayloadAnchorV1Input,
  committed: unknown,
  verified: Readonly<Record<string, unknown>>,
): HeldOutcome {
  const id = INGEST_PAYLOAD_ANCHOR_CHECKS.held_receipt;
  if (input.held_receipt === undefined)
    return {
      finding: finding(id, "skipped", "INGEST_HELD_RECEIPT_NOT_SUPPLIED"),
      status: "not_supplied",
    };
  try {
    if (!verifyIngestV1Receipt(input.held_receipt).ok) {
      return {
        finding: finding(id, "fail", "INGEST_HELD_RECEIPT_SELF_INCONSISTENT"),
        status: "self_inconsistent",
      };
    }
  } catch (error) {
    if (!(error instanceof TypeError) && !(error instanceof RangeError))
      throw error;
    return {
      finding: finding(id, "fail", "INGEST_HELD_RECEIPT_INVALID"),
      status: "invalid",
    };
  }
  const row = input.anchor.anchor_request;
  if (!row || committed === null)
    return {
      finding: finding(id, "indeterminate", "INGEST_HELD_RECEIPT_UNBOUND"),
      status: "unbound",
    };
  const held = canonicalOrNull(input.held_receipt);
  if (held !== null && held === canonicalOrNull(committed)) {
    return {
      finding: finding(id, "pass", null, [ANCHOR_OBSERVATION_ID]),
      status: "bound",
    };
  }
  const core = (input.held_receipt as { core?: unknown }).core;
  const refs =
    core && typeof core === "object"
      ? (core as { receipt_anchor?: unknown }).receipt_anchor
      : undefined;
  if (!refs || typeof refs !== "object" || Array.isArray(refs)) {
    return {
      finding: finding(id, "indeterminate", "INGEST_HELD_RECEIPT_UNBOUND"),
      status: "unbound",
    };
  }
  const r = refs as Readonly<Record<string, unknown>>;
  const present = Object.keys(verified).filter(
    (key) =>
      r[key] !== undefined && r[key] !== null && verified[key] !== undefined,
  );
  if (!present.length)
    return {
      finding: finding(id, "indeterminate", "INGEST_HELD_RECEIPT_UNBOUND"),
      status: "unbound",
    };
  if (
    present.some((key) => verified[key] === null || r[key] !== verified[key])
  ) {
    return {
      finding: finding(
        id,
        "fail",
        "INGEST_HELD_RECEIPT_REFERENCES_OTHER_ANCHOR",
      ),
      status: "references_mismatch",
    };
  }
  return {
    finding: finding(
      id,
      "indeterminate",
      "INGEST_HELD_RECEIPT_REFERENCES_MATCH_CONTENT_UNBOUND",
    ),
    status: "references_match",
  };
}

/** Evaluate the payload-anchor chain. Deterministic apart from the optional local decrypt. */
export async function evaluateIngestPayloadAnchorV1(
  input: IngestPayloadAnchorV1Input,
): Promise<IngestPayloadAnchorV1Result> {
  const C = INGEST_PAYLOAD_ANCHOR_CHECKS;
  const row =
    input.anchor.status === "resolved" ? input.anchor.anchor_request : null;
  const findings: VerificationFinding[] = [];

  // Committed receipt.
  let committedStatus: IngestPayloadAnchorV1Summary["committed_receipt"] =
    "unavailable";
  let committed: unknown = null;
  // Only a JSON payload that is not an object yields a not-computable commitment without a receipt.
  let notObjectPayload = false;
  if (input.anchor.status !== "resolved" || !row) {
    // The anchor resolver is `invalid` only for a well-formed row that contradicts the
    // requested record (a contradiction); anything else leaves the receipt unavailable.
    findings.push(
      finding(
        C.committed_receipt,
        input.anchor.status === "invalid" ? "fail" : "indeterminate",
        input.anchor.reason_code ?? "CORE_ANCHOR_REQUEST_UNAVAILABLE",
      ),
    );
    if (input.anchor.status === "invalid") committedStatus = "invalid";
  } else if (
    row.payload_type !== INGEST_PAYLOAD_TYPE ||
    row.anchor_kind !== "custom"
  ) {
    committedStatus = "unsupported";
    findings.push(
      finding(
        C.committed_receipt,
        "unsupported",
        "INGEST_ANCHOR_NOT_RECEIPT_ANCHOR",
      ),
    );
  } else if (!row.payload_json_present) {
    // Core withholds or lacks the stored receipt: unavailable, not a failure.
    findings.push(
      finding(
        C.committed_receipt,
        "indeterminate",
        "INGEST_COMMITTED_RECEIPT_MISSING",
      ),
    );
  } else if (
    !row.payload_json ||
    typeof row.payload_json !== "object" ||
    Array.isArray(row.payload_json)
  ) {
    // A committed payload that is JSON but not an object cannot be a receipt: not computable.
    committedStatus = "unavailable";
    notObjectPayload = true;
    findings.push(
      finding(
        C.committed_receipt,
        "indeterminate",
        "INGEST_PAYLOAD_NOT_JSON_OBJECT",
      ),
    );
  } else if (input.committed_profile === "invalid") {
    // A malformed receipt served by Core is unusable evidence, never a failure.
    findings.push(
      finding(
        C.committed_receipt,
        "indeterminate",
        "INGEST_COMMITTED_RECEIPT_INVALID",
      ),
    );
  } else if (input.committed_profile === "unsupported") {
    committedStatus = "unsupported";
    findings.push(
      finding(
        C.committed_receipt,
        "unsupported",
        "INGEST_COMMITTED_RECEIPT_UNSUPPORTED",
      ),
    );
  } else {
    committedStatus = "resolved";
    committed = row.payload_json;
    findings.push(
      finding(C.committed_receipt, "pass", null, [ANCHOR_OBSERVATION_ID]),
    );
  }
  const commitment =
    committedStatus === "resolved"
      ? computeCorePayloadCommitmentV1(committed)
      : row && notObjectPayload
        ? computeCorePayloadCommitmentV1(row.payload_json)
        : null;
  const computed = commitment?.status === "computed" ? commitment : null;

  // Ledger plaintext: local decrypt of Mirror-bound bytes, else Core's attested decryption.
  const ledger = await ledgerDecrypt(input);
  findings.push(ledger.finding);
  const corePayload =
    input.core_evidence?.payload_included === true
      ? input.core_evidence.payload
      : undefined;
  let basis: IngestPayloadAnchorV1Summary["ledger_basis"] = "none";
  let parsed: MerkleAnchorEnvelopeV2Parse = Object.freeze({
    status: "unsupported_envelope" as const,
    reason_code: "INGEST_ENVELOPE_UNAVAILABLE",
    envelope: null,
  });
  if (ledger.plaintext) {
    basis = "local_decrypt";
    parsed = parseLocalEnvelope(ledger.plaintext);
  } else if (corePayload !== undefined && corePayload !== null) {
    basis = "core_attested";
    parsed = parseMerkleAnchorEnvelopeV2(corePayload);
  }
  const envelope = parsed.status === "ok" ? parsed.envelope : null;

  // Envelope.
  if (!envelope)
    findings.push(finding(C.envelope, "indeterminate", parsed.reason_code));
  else if (!row)
    findings.push(
      finding(C.envelope, "indeterminate", "CORE_ANCHOR_REQUEST_UNAVAILABLE"),
    );
  else if (
    basis === "local_decrypt" &&
    corePayload !== undefined &&
    corePayload !== null &&
    canonicalOrNull(corePayload) !== coreCanonicalStringifyV1(envelope)
  ) {
    findings.push(
      finding(C.envelope, "fail", "INGEST_ENVELOPE_CORE_ATTESTATION_MISMATCH"),
    );
  } else if (!envelopeMatchesRecord(envelope, input)) {
    findings.push(finding(C.envelope, "fail", "INGEST_ENVELOPE_MISMATCH"));
  } else {
    findings.push(finding(C.envelope, "pass", null, [ANCHOR_OBSERVATION_ID]));
  }

  // payload_hash and payload_bytes against Core's record and the envelope.
  const recordCheck = (
    id: string,
    recomputed: string | number | undefined,
    fromRow: unknown,
    fromEnvelope: unknown,
    mismatch: string,
  ) => {
    if (!row || committedStatus !== "resolved") {
      findings.push(
        finding(id, "indeterminate", "INGEST_COMMITTED_RECEIPT_UNAVAILABLE"),
      );
    } else if (!computed || recomputed === undefined) {
      findings.push(
        finding(
          id,
          "indeterminate",
          commitment?.reason_code ?? "INGEST_PAYLOAD_NOT_COMPUTABLE",
        ),
      );
    } else {
      const result = compare([
        [recomputed, fromRow],
        [recomputed, fromEnvelope],
      ]);
      findings.push(
        result === null
          ? finding(id, "indeterminate", "CORE_ANCHOR_RECORD_INCOMPLETE")
          : result
            ? finding(id, "pass", null, [
                ANCHOR_OBSERVATION_ID,
                PAYLOAD_ANCHOR_OBSERVATION_ID,
              ])
            : finding(id, "fail", mismatch),
      );
    }
  };
  recordCheck(
    C.payload_hash,
    computed?.payload_hash,
    row?.payload_hash,
    envelope?.payload.payload_hash,
    "INGEST_PAYLOAD_HASH_MISMATCH",
  );
  recordCheck(
    C.payload_bytes,
    computed?.payload_bytes,
    row?.payload_bytes,
    envelope?.payload.payload_bytes,
    "INGEST_PAYLOAD_BYTES_MISMATCH",
  );

  // anchor_hash, including the network field.
  let anchorHash: string | null = null;
  const basisHash = computed?.payload_hash ?? row?.payload_hash ?? null;
  if (
    !row ||
    row.payload_type === null ||
    basisHash === null ||
    committedStatus === "unsupported"
  ) {
    findings.push(
      finding(C.anchor_hash, "indeterminate", "CORE_ANCHOR_RECORD_INCOMPLETE"),
    );
  } else {
    anchorHash = computeCoreAnchorHashV1({
      hedera_network: input.network,
      proof_date: row.proof_date,
      domain: row.domain,
      payload_type: row.payload_type,
      payload_hash: basisHash,
    });
    const result = compare([
      [anchorHash, row.anchor_hash],
      [anchorHash, envelope?.payload.anchor_hash],
    ]);
    findings.push(
      result
        ? finding(C.anchor_hash, "pass", null, [
            ANCHOR_OBSERVATION_ID,
            PAYLOAD_ANCHOR_OBSERVATION_ID,
          ])
        : finding(C.anchor_hash, "fail", "INGEST_ANCHOR_HASH_MISMATCH"),
    );
  }

  // Ledger metadata: Core's record and Core's message evidence against Mirror.
  const tx = input.core_evidence?.tx;
  const messageConsensus = mirrorFact(
    input.mirror,
    "hedera.consensus_timestamp_exact",
  );
  const transactionConsensus = mirrorFact(
    input.mirror,
    "hedera.transaction_consensus_timestamp_exact",
  );
  if (
    !row ||
    !input.core_evidence ||
    input.mirror?.status !== "resolved" ||
    row.hcs_topic_id === null ||
    row.hcs_transaction_id === null
  ) {
    findings.push(
      finding(
        C.ledger_metadata,
        "indeterminate",
        "INGEST_LEDGER_METADATA_UNAVAILABLE",
      ),
    );
  } else {
    const result = compare([
      [row.hcs_topic_id, mirrorFact(input.mirror, "hedera.topic_id")],
      [row.hcs_topic_id, input.core_evidence.topic.topic_id],
      [row.hcs_transaction_id, tx?.transaction_id ?? null],
      // Mirror is queried with Core's transaction id, so its echo of that id is not corroboration.
      // Mirror's own transaction record must instead carry the consensus timestamp of the topic
      // message: Hedera gives each transaction a unique consensus timestamp.
      [row.hcs_message_id, tx?.message_id ?? null],
      [tx?.consensus_timestamp ?? null, messageConsensus],
      [transactionConsensus, messageConsensus],
    ]);
    findings.push(
      result
        ? finding(C.ledger_metadata, "pass", null, [
            ANCHOR_OBSERVATION_ID,
            "ingest.hedera_mirror",
          ])
        : finding(C.ledger_metadata, "fail", "INGEST_LEDGER_METADATA_MISMATCH"),
    );
  }

  const passed = (id: string) =>
    findings.some((entry) => entry.check_id === id && entry.outcome === "pass");
  const transactionBinding: IngestPayloadAnchorV1Summary["transaction_binding"] =
    !row || row.hcs_transaction_id === null
      ? "none"
      : passed(C.ledger_metadata) &&
          transactionConsensus !== null &&
          transactionConsensus === messageConsensus
        ? "mirror_bound"
        : "core_reported";
  // Held-receipt references are compared only with chain values a passing check established.
  const verified: Readonly<Record<string, unknown>> = row
    ? {
        id: row.id,
        payload_hash:
          computed && passed(C.payload_hash)
            ? computed.payload_hash
            : undefined,
        payload_bytes:
          computed && passed(C.payload_bytes)
            ? computed.payload_bytes
            : undefined,
        anchor_hash: passed(C.anchor_hash) ? anchorHash : undefined,
        payload_type: passed(C.envelope) ? row.payload_type : undefined,
        hedera_network: passed(C.anchor_hash) ? input.network : undefined,
        domain: passed(C.envelope) ? row.domain : undefined,
        leaf_id: passed(C.envelope) ? row.leaf_id : undefined,
        leaf_hash: passed(C.envelope) ? row.leaf_hash : undefined,
        hcs_topic_id: passed(C.ledger_metadata) ? row.hcs_topic_id : undefined,
        // A Core-reported transaction id is never treated as established on its own.
        hcs_transaction_id:
          transactionBinding === "mirror_bound"
            ? row.hcs_transaction_id
            : undefined,
        hcs_message_id: passed(C.ledger_metadata)
          ? row.hcs_message_id
          : undefined,
      }
    : {};
  const held = heldReceipt(
    input,
    committedStatus === "resolved" ? committed : null,
    verified,
  );
  findings.push(held.finding);

  const paths = computed ? computed.excluded_paths : [];
  const listed = paths.slice(0, MAX_LISTED_PATHS);
  findings.push(
    computed
      ? finding(
          C.commitment_boundary,
          "pass",
          "INGEST_COMMITMENT_BOUNDARY_DISCLOSED",
          [PAYLOAD_ANCHOR_OBSERVATION_ID],
        )
      : finding(
          C.commitment_boundary,
          "skipped",
          "INGEST_COMMITMENT_BOUNDARY_UNAVAILABLE",
        ),
  );

  const observations: VerificationObservation[] = [];
  if (row) {
    observations.push(
      Object.freeze({
        id: ANCHOR_OBSERVATION_ID,
        subject: Object.freeze({ ...input.subject }),
        source: "authorized_service" as const,
        resolver_id: "core.authorized-anchor-request.v1",
        facts: Object.freeze([
          available("anchor_request.id", row.id),
          available("anchor_request.proof_date", row.proof_date),
          available("anchor_request.domain", row.domain),
          optional(
            "anchor_request.payload_type",
            row.payload_type,
            "CORE_ANCHOR_FIELD_UNAVAILABLE",
          ),
          optional(
            "anchor_request.payload_hash",
            row.payload_hash,
            "CORE_ANCHOR_FIELD_UNAVAILABLE",
          ),
          optional(
            "anchor_request.payload_bytes",
            row.payload_bytes,
            "CORE_ANCHOR_FIELD_UNAVAILABLE",
          ),
          available("anchor_request.anchor_hash", row.anchor_hash),
          optional(
            "anchor_request.hcs_topic_id",
            row.hcs_topic_id,
            "CORE_ANCHOR_FIELD_UNAVAILABLE",
          ),
          optional(
            "anchor_request.hcs_transaction_id",
            row.hcs_transaction_id,
            "CORE_ANCHOR_FIELD_UNAVAILABLE",
          ),
        ]),
      }),
    );
  }
  observations.push(
    Object.freeze({
      id: PAYLOAD_ANCHOR_OBSERVATION_ID,
      subject: Object.freeze({ ...input.subject }),
      source: "local_computation" as const,
      facts: Object.freeze([
        available("payload_anchor.profile", INGEST_PAYLOAD_ANCHOR_PROFILE),
        available("payload_anchor.ledger_basis", basis),
        computed
          ? available(
              "payload_anchor.payload_hash_recomputed",
              computed.payload_hash,
            )
          : unavailable(
              "payload_anchor.payload_hash_recomputed",
              commitment?.reason_code ?? "INGEST_COMMITTED_RECEIPT_UNAVAILABLE",
            ),
        computed
          ? available(
              "payload_anchor.payload_bytes_recomputed",
              computed.payload_bytes,
            )
          : unavailable(
              "payload_anchor.payload_bytes_recomputed",
              commitment?.reason_code ?? "INGEST_COMMITTED_RECEIPT_UNAVAILABLE",
            ),
        anchorHash
          ? available("payload_anchor.anchor_hash_recomputed", anchorHash)
          : unavailable(
              "payload_anchor.anchor_hash_recomputed",
              "CORE_ANCHOR_RECORD_INCOMPLETE",
            ),
        ...(computed
          ? [
              available(
                "boundary.ignored_key_rule",
                "core-ignore-hash-keys-v1",
              ),
              available("boundary.hash_limits", "core-default"),
              available("boundary.payload_bytes_committed", false),
              available("boundary.excluded_path_count", paths.length),
              ...listed.map((path, i) =>
                available(
                  `boundary.excluded_path.${String(i).padStart(3, "0")}`,
                  path,
                ),
              ),
            ]
          : []),
      ]),
    }),
  );

  const outcome = (id: string) =>
    findings.find((entry) => entry.check_id === id)?.outcome;
  const complete =
    INGEST_PAYLOAD_ANCHOR_REQUIRED.every((id) => outcome(id) === "pass") &&
    (outcome(C.ledger_decrypt) === "pass" ||
      outcome(C.ledger_decrypt) === "skipped");

  return Object.freeze({
    findings: Object.freeze(findings),
    observations: Object.freeze(observations),
    complete,
    summary: Object.freeze({
      profile: INGEST_PAYLOAD_ANCHOR_PROFILE,
      anchor_request: input.anchor.status,
      committed_receipt: committedStatus,
      payload_commitment:
        commitment === null ? ("unavailable" as const) : commitment.status,
      envelope: parsed.status,
      ledger_basis: basis,
      transaction_binding: transactionBinding,
      ledger_decrypt: ledger.status,
      held_receipt: held.status,
      claim_boundary: computed
        ? Object.freeze({
            ignored_key_rule: "core-ignore-hash-keys-v1" as const,
            excluded_paths: Object.freeze(listed),
            excluded_paths_truncated: paths.length > listed.length,
            payload_bytes_committed: false as const,
            hash_limits: "core-default" as const,
          })
        : null,
    }),
  });
}

/** @internal Pinned for tests and documentation. */
export const INGEST_PAYLOAD_ANCHOR_HASH_LIMITS = CORE_HASH_LIMITS_V1;
