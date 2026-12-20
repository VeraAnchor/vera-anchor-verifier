import { describe, expect, it } from "vitest";
import {
  VERIFICATION_POLICY_SCHEMA_VERSION,
  type VerificationPolicyV1,
} from "../../src/policy/contractV1.js";
import { assessPortableVerificationPolicyV1 } from "../../src/policy/evaluateV1.js";
import type { PortableVerificationReportV1 } from "../../src/reports/portableV1.js";
import {
  isUnusableEvidenceFailureV1,
  validatePortableVerificationReportV1,
} from "../../src/reports/validationV1.js";
import saved from "./fixtures/legacyIndeterminateReportsV1.json" with {
  type: "json",
};

type Expected = Readonly<{
  recorded: string;
  current: string;
  legacy_rule_applied: boolean;
  decision: string;
}>;

const reports = saved.reports as unknown as Record<
  string,
  PortableVerificationReportV1
>;
const expected = saved.expected as Record<string, Expected>;
const cases = Object.entries(reports).map(
  ([name, report]) => [name, report] as const,
);

function policy(report: PortableVerificationReportV1): VerificationPolicyV1 {
  return {
    schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
    subject: report.core.intent.subject as VerificationPolicyV1["subject"],
    report_kind: report.kind,
    required_checks: [...saved.policy_required_checks],
  };
}

describe("portable reports saved by 0.4.0", () => {
  it("covers both 0.4.0 releases, every report with one expectation", () => {
    expect(saved.producers).toEqual([
      "@veraanchor/verifier@0.4.0",
      "vera-anchor-verifier@0.4.0",
    ]);
    expect(Object.keys(expected)).toEqual(Object.keys(reports));
    expect(cases.length).toBe(61);
  });

  it.each(cases)("%s still validates unchanged", (name, report) => {
    const before = JSON.stringify(report);
    const want = expected[name]!;
    const validation = validatePortableVerificationReportV1(report);
    expect(validation).toMatchObject({ status: "valid", reason_code: null });
    expect(JSON.stringify(report)).toBe(before);
    expect(report.context.consistency).toBe(want.recorded);
    expect(validation.aggregate_interpretation).toEqual({
      recorded: want.recorded,
      current: want.current,
      legacy_rule_applied: want.legacy_rule_applied,
    });
    expect(want.legacy_rule_applied).toBe(want.recorded !== want.current);
    const decision = assessPortableVerificationPolicyV1(report, policy(report));
    expect(decision.decision).toBe(want.decision);
    // Policy reads the current aggregate: a saved failure for unusable evidence is unresolved, not denied.
    expect(
      decision.reason_codes.some((code) => code.endsWith("_CONFLICT")),
    ).toBe(want.current === "conflict");
  });

  it("keeps a saved authorized Core or public invalid as conflict", () => {
    const invalid = cases.filter(([, report]) => {
      const resolution = report.context.resolution as Record<string, string>;
      return (
        resolution.authorized_core === "invalid" ||
        resolution.public_record === "invalid" ||
        resolution.publication_disclosure === "invalid"
      );
    });
    expect(invalid.length).toBeGreaterThanOrEqual(9);
    for (const [name] of invalid)
      expect(expected[name]!.current).toBe("conflict");
  });
});

describe("failures earlier releases recorded for unusable evidence", () => {
  it.each([
    [
      "triangulation.authorized_ingest.receipt_profile",
      "AUTHORIZED_INGEST_RECEIPT_INVALID",
      true,
    ],
    [
      "ingest.payload_anchor.committed_receipt",
      "INGEST_COMMITTED_RECEIPT_INVALID",
      true,
    ],
    [
      "ingest.payload_anchor.committed_receipt",
      "CORE_ANCHOR_REQUEST_LOCATOR_MISMATCH",
      false,
    ],
    [
      "triangulation.authorized_ingest.receipt_profile",
      "AUTHORIZED_INGEST_RECEIPT_UNSUPPORTED",
      false,
    ],
  ])("%s %s -> %s", (check, code, unusable) => {
    expect(
      isUnusableEvidenceFailureV1({
        check_id: check,
        outcome: "fail",
        reason_code: code,
      } as never),
    ).toBe(unusable);
  });
});
