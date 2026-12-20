import { describe, expect, it } from "vitest";
import { resolveAuthorizedAnchorRequestV1 } from "../../src/resolvers/coreAnchorRequestV1.js";
import forms from "./fixtures/coreProofDateFormsV1.json" with { type: "json" };

const ID = "33333333-3333-4333-8333-333333333333";
const ROW = {
  id: ID,
  proof_date: "2026-12-18",
  hedera_network: "testnet",
  domain: "hf:ingest",
  anchor_kind: "custom",
  payload_type: "ingest_receipt_v1",
  payload_hash: "a".repeat(128),
  payload_bytes: 12,
  anchor_hash: "b".repeat(128),
  leaf_id: null,
  leaf_hash: null,
  hcs_topic_id: "0.0.7001",
  hcs_transaction_id: "0.0.1001@1766059200.000000001",
  hcs_message_id: "7@0.0.7001",
  payload_json: { v: "v1" },
};

async function resolve(proofDate: unknown) {
  const fetchImpl = async () =>
    Response.json({ ok: true, result: { ...ROW, proof_date: proofDate } });
  return resolveAuthorizedAnchorRequestV1(
    {
      base_url: "https://core.example.test",
      auth_provider: { authorize: () => ({ authorization: "Bearer test" }) },
      fetch_impl: fetchImpl as typeof fetch,
    },
    { network: "testnet", id: ID, proof_date: forms.requested },
  );
}

describe("Core anchor request proof_date forms", () => {
  it.each(forms.cases.map((entry) => [entry.id, entry] as const))(
    "%s",
    async (_id, entry) => {
      const result = await resolve(entry.proof_date);
      if (entry.result === "resolved") {
        expect(result.status).toBe("resolved");
        // The request's date is recorded, never Core's rendering of it.
        expect(result.anchor_request?.proof_date).toBe(forms.requested);
      } else {
        // Only a well-formed row for another record contradicts it; a malformed one is unavailable.
        expect([result.status, result.reason_code]).toEqual([
          entry.result.endsWith("_MISMATCH") ? "invalid" : "unavailable",
          entry.result,
        ]);
        expect(result.anchor_request).toBeNull();
      }
    },
    10_000,
  );
});
