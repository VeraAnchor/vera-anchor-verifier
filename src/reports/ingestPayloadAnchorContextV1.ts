/**
 * Portable-report context for the Ingest payload-anchor chain. Shared by the report builder
 * and the validator so that a summary can never claim more than its findings establish.
 */
import type {
  VerificationFinding,
  VerificationObservation,
  VerificationOutcome,
} from "../contracts/verification.js";
import {
  INGEST_PAYLOAD_ANCHOR_CHECKS as C,
  INGEST_PAYLOAD_ANCHOR_PROFILE,
  INGEST_PAYLOAD_ANCHOR_REQUIRED,
} from "../triangulation/ingestPayloadAnchorV1.js";

const KEYS = [
  "profile",
  "anchor_request",
  "committed_receipt",
  "payload_commitment",
  "envelope",
  "ledger_basis",
  "transaction_binding",
  "ledger_decrypt",
  "held_receipt",
  "claim_boundary",
];
const BOUNDARY_KEYS = [
  "ignored_key_rule",
  "excluded_paths",
  "excluded_paths_truncated",
  "payload_bytes_committed",
  "hash_limits",
];
const ANCHOR = [
  "resolved",
  "unauthorized",
  "forbidden",
  "not_found",
  "rate_limited",
  "unavailable",
  "invalid",
];
const DECRYPT = [
  "decrypted",
  "not_requested",
  "unbound",
  "invalid_encoding",
  "invalid_key",
  "decrypt_failed",
  "unavailable",
];
const PATH = /^\$/;

export type IngestPayloadAnchorContextV1 = Readonly<{
  context: Readonly<Record<string, unknown>>;
  complete: boolean;
}>;

function fail(): never {
  throw new TypeError("Inconsistent Ingest payload-anchor context");
}

function exact(
  value: unknown,
  keys: readonly string[],
): Readonly<Record<string, unknown>> {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail();
  const row = value as Readonly<Record<string, unknown>>;
  const actual = Object.keys(row);
  if (
    actual.length !== keys.length ||
    !actual.every((key) => keys.includes(key))
  )
    fail();
  return row;
}

function oneOf(value: unknown, allowed: readonly string[]): string {
  if (typeof value !== "string" || !allowed.includes(value)) fail();
  return value;
}

/** True when any payload-anchor finding is present (a current-format report). */
export function hasIngestPayloadAnchorFindingsV1(
  findings: readonly VerificationFinding[],
): boolean {
  const ids = Object.values(C) as string[];
  return findings.some((entry) => ids.includes(entry.check_id));
}

/** An available fact of the report's Hedera Mirror observation, or null. */
function mirrorFact(
  observations: readonly VerificationObservation[],
  key: string,
): unknown {
  const mirror = observations.filter(
    (entry) =>
      entry.id === "ingest.hedera_mirror" && entry.source === "hedera_mirror",
  );
  if (mirror.length !== 1) return null;
  const facts = (mirror[0] as VerificationObservation).facts.filter(
    (fact) => fact.key === key,
  );
  return facts.length === 1 && facts[0]?.state === "available"
    ? (facts[0].value ?? null)
    : null;
}

export function checkIngestPayloadAnchorContextV1(
  summary: unknown,
  findings: readonly VerificationFinding[],
  observations: readonly VerificationObservation[],
): IngestPayloadAnchorContextV1 {
  const row = exact(summary, KEYS);
  const outcome = (id: string): VerificationOutcome => {
    const matches = findings.filter((entry) => entry.check_id === id);
    if (matches.length !== 1) fail();
    return (matches[0] as VerificationFinding).outcome;
  };
  for (const id of Object.values(C)) outcome(id);
  if (row.profile !== INGEST_PAYLOAD_ANCHOR_PROFILE) fail();
  const anchor = oneOf(row.anchor_request, ANCHOR);
  const committed = oneOf(row.committed_receipt, [
    "resolved",
    "invalid",
    "unsupported",
    "unavailable",
  ]);
  const commitment = oneOf(row.payload_commitment, [
    "computed",
    "not_computable",
    "unavailable",
  ]);
  const envelope = oneOf(row.envelope, ["ok", "unsupported_envelope"]);
  const basis = oneOf(row.ledger_basis, [
    "local_decrypt",
    "core_attested",
    "none",
  ]);
  const binding = oneOf(row.transaction_binding, [
    "mirror_bound",
    "core_reported",
    "none",
  ]);
  const decrypt = oneOf(row.ledger_decrypt, DECRYPT);
  const held = oneOf(row.held_receipt, [
    "not_supplied",
    "bound",
    "unbound",
    "references_match",
    "references_mismatch",
    "self_inconsistent",
    "invalid",
  ]);

  const committedOutcome = {
    resolved: "pass",
    invalid: "fail",
    unsupported: "unsupported",
    unavailable: "indeterminate",
  }[committed];
  if (outcome(C.committed_receipt) !== committedOutcome) fail();
  if (
    committed === "resolved" &&
    (anchor !== "resolved" || commitment === "unavailable")
  )
    fail();
  // Not resolved means no commitment, except a committed payload that is JSON but not an object.
  if (
    committed !== "resolved" &&
    commitment !== "unavailable" &&
    !(
      committed === "unavailable" &&
      anchor === "resolved" &&
      commitment === "not_computable"
    )
  )
    fail();
  if (
    anchor !== "resolved" &&
    committed !== (anchor === "invalid" ? "invalid" : "unavailable")
  )
    fail();

  // Independent plaintext corroboration requires a passing local decrypt of Mirror-bound bytes.
  const decryptOutcome = outcome(C.ledger_decrypt);
  if ((decrypt === "decrypted") !== (decryptOutcome === "pass")) fail();
  if ((decrypt === "not_requested") !== (decryptOutcome === "skipped")) fail();
  if (
    decrypt !== "decrypted" &&
    decrypt !== "not_requested" &&
    decryptOutcome !== "indeterminate"
  )
    fail();
  if ((basis === "local_decrypt") !== (decrypt === "decrypted")) fail();
  if (envelope === "ok" && basis === "none") fail();
  if (
    envelope === "unsupported_envelope" &&
    outcome(C.envelope) !== "indeterminate"
  )
    fail();

  // Mirror binds the transaction id only with a passing ledger check and Mirror's own
  // transaction record at the topic message's consensus timestamp.
  if (binding === "mirror_bound") {
    const transaction = mirrorFact(
      observations,
      "hedera.transaction_consensus_timestamp_exact",
    );
    if (
      outcome(C.ledger_metadata) !== "pass" ||
      typeof transaction !== "string" ||
      transaction !==
        mirrorFact(observations, "hedera.consensus_timestamp_exact")
    )
      fail();
  }

  const heldOutcome = {
    not_supplied: "skipped",
    bound: "pass",
    unbound: "indeterminate",
    references_match: "indeterminate",
    references_mismatch: "fail",
    self_inconsistent: "fail",
    invalid: "fail",
  }[held];
  if (outcome(C.held_receipt) !== heldOutcome) fail();

  let boundary: Readonly<Record<string, unknown>> | null = null;
  if (row.claim_boundary === null) {
    if (
      commitment === "computed" ||
      outcome(C.commitment_boundary) !== "skipped"
    )
      fail();
  } else {
    if (commitment !== "computed" || outcome(C.commitment_boundary) !== "pass")
      fail();
    const b = exact(row.claim_boundary, BOUNDARY_KEYS);
    if (
      b.ignored_key_rule !== "core-ignore-hash-keys-v1" ||
      b.payload_bytes_committed !== false ||
      b.hash_limits !== "core-default" ||
      typeof b.excluded_paths_truncated !== "boolean" ||
      !Array.isArray(b.excluded_paths) ||
      b.excluded_paths.length > 200 ||
      !b.excluded_paths.every(
        (p) => typeof p === "string" && PATH.test(p) && p.length <= 4096,
      )
    )
      fail();
    boundary = Object.freeze({
      ...b,
      excluded_paths: Object.freeze([...(b.excluded_paths as string[])]),
    });
  }
  if (commitment !== "computed") {
    for (const id of [C.payload_hash, C.payload_bytes])
      if (outcome(id) === "pass") fail();
  }

  const complete =
    INGEST_PAYLOAD_ANCHOR_REQUIRED.every((id) => outcome(id) === "pass") &&
    (decryptOutcome === "pass" || decryptOutcome === "skipped");
  return Object.freeze({
    complete,
    context: Object.freeze({
      profile: INGEST_PAYLOAD_ANCHOR_PROFILE,
      anchor_request: anchor,
      committed_receipt: committed,
      payload_commitment: commitment,
      envelope,
      ledger_basis: basis,
      transaction_binding: binding,
      ledger_decrypt: decrypt,
      held_receipt: held,
      claim_boundary: boundary,
    }),
  });
}
