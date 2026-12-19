import { describe, expect, it } from "vitest";
import {
  VERIFICATION_POLICY_SCHEMA_VERSION,
  type VerificationPolicyV1,
} from "../../src/policy/contractV1.js";
import { assessPortableVerificationPolicyV1 } from "../../src/policy/evaluateV1.js";
import type { PortableVerificationReportV1 } from "../../src/reports/portableV1.js";
import { validatePortableVerificationReportV1 } from "../../src/reports/validationV1.js";
import legacyExecution from "./fixtures/legacyExecutionReportsV1.json" with {
  type: "json",
};
import legacy from "./fixtures/legacyPortableReportsV1.json" with {
  type: "json",
};

type Producer = Readonly<{
  producer: string;
  reports: Record<string, PortableVerificationReportV1>;
  not_buildable: Record<string, string>;
}>;

const producers = legacy.producers as unknown as Producer[];
const cases = producers.flatMap((entry) =>
  Object.entries(entry.reports).map(
    ([name, report]) => [`${entry.producer} ${name}`, name, report] as const,
  ),
);

function policy(report: PortableVerificationReportV1): VerificationPolicyV1 {
  return {
    schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
    subject: report.core.intent.subject as VerificationPolicyV1["subject"],
    report_kind: report.kind,
    required_checks: [`${report.core.intent.subject.kind}.source_binding`],
  };
}

describe("portable reports saved by releases before 0.4.0", () => {
  it("covers JS 0.3.1 and 0.3.2 and Python 0.2.1 and 0.2.2", () => {
    expect(producers.map((entry) => entry.producer)).toEqual([
      "@veraanchor/verifier@0.3.1",
      "@veraanchor/verifier@0.3.2",
      "vera-anchor-verifier@0.2.1",
      "vera-anchor-verifier@0.2.2",
    ]);
    for (const entry of producers) {
      expect(Object.keys(entry.reports)).toEqual(
        expect.arrayContaining([
          "authorized_dataset_triangulation.pass",
          "authorized_dataset_triangulation.conflict",
          "public_triangulation.source_mismatch",
        ]),
      );
    }
    // Earlier releases could not build an authorized Ingest report for a source failure.
    for (const entry of producers) {
      expect(
        entry.not_buildable["authorized_ingest_triangulation.source_mismatch"],
      ).toBe("Inconsistent authorized Ingest aggregate");
    }
  });

  it.each(cases)(
    "%s still validates unchanged",
    (_label, name, report) => {
      const before = JSON.stringify(report);
      expect(validatePortableVerificationReportV1(report)).toMatchObject({
        status: "valid",
        reason_code: null,
      });
      expect(JSON.stringify(report)).toBe(before);
      if (name.endsWith(".source_mismatch"))
        expect(report.context.consistency).toBe("conflict");
      // Only a saved source failure needed an earlier rule; the current rules read it as source_failed.
      const recorded = report.context.consistency as string;
      expect(
        validatePortableVerificationReportV1(report).aggregate_interpretation,
      ).toEqual(
        name.endsWith(".source_mismatch")
          ? { recorded, current: "source_failed", legacy_rule_applied: true }
          : { recorded, current: recorded, legacy_rule_applied: false },
      );
    },
    15_000,
  );

  it.each(cases.filter(([, name]) => name.endsWith(".source_mismatch")))(
    "%s still fails policy closed",
    (_label, _name, report) => {
      const decision = assessPortableVerificationPolicyV1(
        report,
        policy(report),
      );
      expect(decision.decision).toBe("deny");
      expect(decision.requirements).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            key: "check.dataset.source_binding",
            outcome: "fail",
          }),
        ]),
      );
    },
  );

  it("is byte-identical across the JavaScript and Python producers", () => {
    const [js031, js032, py021, py022] = producers;
    expect(py021?.reports).toEqual(js031?.reports);
    expect(py022?.reports).toEqual(js032?.reports);
  });

  it("detects tampering with a saved source-failure aggregate", () => {
    const report =
      producers[1]?.reports["authorized_dataset_triangulation.source_mismatch"];
    if (!report) throw new Error("missing fixture");
    const tampered = {
      ...report,
      context: { ...report.context, consistency: "source_failed" },
    };
    expect(validatePortableVerificationReportV1(tampered)).toMatchObject({
      status: "invalid",
      reason_code: "PORTABLE_REPORT_DIGEST_MISMATCH",
    });
  });
});

type ExecutionGroup = Readonly<{
  producers: string[];
  reports: Record<string, PortableVerificationReportV1>;
}>;

const executionGroups = legacyExecution.groups as unknown as ExecutionGroup[];
const executionExpected = legacyExecution.expected as Record<
  string,
  { recorded: string; current: string }
>;
const executionCases = executionGroups.flatMap((group) =>
  Object.entries(group.reports).map(
    ([name, report]) =>
      [`${group.producers.join(", ")} ${name}`, name, report] as const,
  ),
);

function executionPolicy(
  report: PortableVerificationReportV1,
): VerificationPolicyV1 {
  return {
    schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
    subject: report.core.intent.subject as VerificationPolicyV1["subject"],
    report_kind: "execution_triangulation",
    required_checks: ["intent.subject"],
    execution_scope: report.context.verification_scope as NonNullable<
      VerificationPolicyV1["execution_scope"]
    >,
  };
}

describe("execution reports saved by releases before 0.4.0", () => {
  it("covers JS 0.3.1 and 0.3.2 and Python 0.2.1 and 0.2.2 for every expected case", () => {
    expect(executionGroups.flatMap((group) => group.producers)).toEqual([
      "@veraanchor/verifier@0.3.1",
      "@veraanchor/verifier@0.3.2",
      "vera-anchor-verifier@0.2.1",
      "vera-anchor-verifier@0.2.2",
    ]);
    for (const group of executionGroups)
      expect(Object.keys(group.reports).sort()).toEqual(
        Object.keys(executionExpected).sort(),
      );
  });

  it.each(executionCases)(
    "%s still validates unchanged and discloses its interpretation",
    (_label, name, report) => {
      const before = JSON.stringify(report);
      const expected = executionExpected[name];
      if (!expected) throw new Error(`missing expectation for ${name}`);
      expect(report.context.triangulation).toMatchObject({
        consistency: expected.recorded,
      });
      expect(validatePortableVerificationReportV1(report)).toMatchObject({
        status: "valid",
        reason_code: null,
        aggregate_interpretation: {
          ...expected,
          legacy_rule_applied: expected.recorded !== expected.current,
        },
      });
      expect(JSON.stringify(report)).toBe(before);
    },
  );

  it.each(
    executionCases.filter(([, name]) =>
      [".source_mismatch", ".mirror_unavailable_source_mismatch"].some((end) =>
        name.endsWith(end),
      ),
    ),
  )(
    "%s keeps the earlier execution code and is reported as a source failure",
    (_label, _name, report) => {
      expect(report.context.public_execution).toMatchObject({
        status: "conflict",
        reason_code: "EXECUTION_SOURCE_OR_COMPARISON_CONFLICT",
      });
      const decision = assessPortableVerificationPolicyV1(
        report,
        executionPolicy(report),
      );
      expect(decision.decision).toBe("deny");
      expect(decision.reason_codes).toContain(
        "POLICY_PUBLIC_EVIDENCE_SOURCE_FAILED",
      );
      expect(decision.reason_codes).toContain(
        "POLICY_SOURCE_VERIFICATION_FAILED",
      );
      expect(
        decision.reason_codes.some((code) => code.includes("CONFLICT")),
      ).toBe(false);
    },
  );

  it.each(
    executionCases.filter(
      ([, name]) =>
        name.includes(".mirror_tx_failed") ||
        name.endsWith(".mirror_message_scope"),
    ),
  )("%s is a conflict under the current rules", (_label, _name, report) => {
    const decision = assessPortableVerificationPolicyV1(
      report,
      executionPolicy(report),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.reason_codes).toContain("POLICY_PUBLIC_EVIDENCE_CONFLICT");
  });
});
