// Test doubles for suites that exercise the authorized Ingest aggregate and report plumbing around
// the payload-anchor checks rather than the checks themselves (those run unmocked in the
// decision-matrix suite). The neutral result is a complete chain with a Core-attested basis.
import type { AuthorizedAnchorRequestV1Result } from "../../../src/resolvers/coreAnchorRequestV1.js";
import {
  INGEST_PAYLOAD_ANCHOR_CHECKS as C,
  INGEST_PAYLOAD_ANCHOR_PROFILE,
  type IngestPayloadAnchorV1Result,
} from "../../../src/triangulation/ingestPayloadAnchorV1.js";

export const ANCHOR_REQUEST_REF = Object.freeze({
  id: "11111111-1111-4111-8111-111111111111",
  proof_date: "2026-12-18",
});

export function resolvedAnchorRequestV1(
  payload: unknown,
): AuthorizedAnchorRequestV1Result {
  return Object.freeze({
    status: "resolved" as const,
    reason_code: null,
    anchor_request: Object.freeze({
      ...ANCHOR_REQUEST_REF,
      hedera_network: "testnet" as const,
      domain: "hf:ingest",
      anchor_kind: "custom",
      payload_type: "ingest_receipt_v1",
      payload_hash: "a".repeat(128),
      payload_bytes: 256,
      anchor_hash: "b".repeat(128),
      leaf_id: null,
      leaf_hash: null,
      hcs_topic_id: "0.0.12345",
      hcs_transaction_id: null,
      hcs_message_id: "7@0.0.12345",
      payload_json_present: payload !== null && payload !== undefined,
      payload_json: payload,
    }),
  });
}

export function neutralPayloadAnchorV1(): IngestPayloadAnchorV1Result {
  const pass = (check_id: string) =>
    Object.freeze({
      check_id,
      outcome: "pass" as const,
      reason_code: null,
      observation_ids: Object.freeze([]),
    });
  const skipped = (check_id: string, reason_code: string) =>
    Object.freeze({
      check_id,
      outcome: "skipped" as const,
      reason_code,
      observation_ids: Object.freeze([]),
    });
  return Object.freeze({
    findings: Object.freeze([
      pass(C.committed_receipt),
      pass(C.payload_hash),
      pass(C.payload_bytes),
      pass(C.anchor_hash),
      pass(C.envelope),
      pass(C.ledger_metadata),
      skipped(C.ledger_decrypt, "LEDGER_DECRYPT_NOT_REQUESTED"),
      skipped(C.held_receipt, "INGEST_HELD_RECEIPT_NOT_SUPPLIED"),
      Object.freeze({
        ...pass(C.commitment_boundary),
        reason_code: "INGEST_COMMITMENT_BOUNDARY_DISCLOSED",
      }),
    ]),
    observations: Object.freeze([]),
    complete: true,
    summary: Object.freeze({
      profile: INGEST_PAYLOAD_ANCHOR_PROFILE,
      anchor_request: "resolved" as const,
      committed_receipt: "resolved" as const,
      payload_commitment: "computed" as const,
      envelope: "ok" as const,
      ledger_basis: "core_attested" as const,
      transaction_binding: "none" as const,
      ledger_decrypt: "not_requested" as const,
      held_receipt: "not_supplied" as const,
      claim_boundary: Object.freeze({
        ignored_key_rule: "core-ignore-hash-keys-v1" as const,
        excluded_paths: Object.freeze(["$.evidence.idempotency_key"]),
        excluded_paths_truncated: false,
        payload_bytes_committed: false as const,
        hash_limits: "core-default" as const,
      }),
    }),
  });
}
