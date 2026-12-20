import { describe, expect, it } from "vitest";
import type { VerificationObservation } from "../../src/contracts/verification.js";
import { checkIngestPayloadAnchorContextV1 } from "../../src/reports/ingestPayloadAnchorContextV1.js";
import { neutralPayloadAnchorV1 } from "./fixtures/payloadAnchorStubV1.js";

const MESSAGE_CONSENSUS = "1766059200.000000002";

function mirror(transactionConsensus: string | null): VerificationObservation {
  return {
    id: "ingest.hedera_mirror",
    subject: {
      kind: "ingest",
      id: "research.ingest",
      hedera_network: "testnet",
    },
    source: "hedera_mirror",
    facts: [
      {
        key: "hedera.consensus_timestamp_exact",
        state: "available",
        value: MESSAGE_CONSENSUS,
      },
      ...(transactionConsensus === null
        ? []
        : [
            {
              key: "hedera.transaction_consensus_timestamp_exact",
              state: "available" as const,
              value: transactionConsensus,
            },
          ]),
    ],
  };
}

function check(
  binding: string,
  observations: readonly VerificationObservation[],
  ledger = "pass",
) {
  const base = neutralPayloadAnchorV1();
  const findings = base.findings.map((entry) =>
    entry.check_id === "triangulation.ingest_payload_anchor.ledger_metadata"
      ? { ...entry, outcome: ledger as "pass" | "fail" }
      : entry,
  );
  return () =>
    checkIngestPayloadAnchorContextV1(
      { ...base.summary, transaction_binding: binding },
      findings,
      observations,
    );
}

describe("Ingest payload-anchor transaction binding in the portable context", () => {
  it("accepts mirror_bound only with a passing ledger check and Mirror's transaction record at the message timestamp", () => {
    expect(
      check("mirror_bound", [mirror(MESSAGE_CONSENSUS)])().context
        .transaction_binding,
    ).toBe("mirror_bound");
    expect(check("mirror_bound", [mirror("1766059200.000000009")])).toThrow(
      "Inconsistent Ingest payload-anchor context",
    );
    expect(check("mirror_bound", [mirror(null)])).toThrow(
      "Inconsistent Ingest payload-anchor context",
    );
    expect(check("mirror_bound", [])).toThrow(
      "Inconsistent Ingest payload-anchor context",
    );
    expect(check("mirror_bound", [mirror(MESSAGE_CONSENSUS)], "fail")).toThrow(
      "Inconsistent Ingest payload-anchor context",
    );
  });

  it("always accepts the weaker core_reported and none labels, and rejects unknown labels", () => {
    expect(
      check("core_reported", [mirror(MESSAGE_CONSENSUS)])().context
        .transaction_binding,
    ).toBe("core_reported");
    expect(check("none", [])().context.transaction_binding).toBe("none");
    expect(check("independent", [mirror(MESSAGE_CONSENSUS)])).toThrow(
      "Inconsistent Ingest payload-anchor context",
    );
  });
});
