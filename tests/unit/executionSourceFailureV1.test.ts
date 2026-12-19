import { describe, expect, it } from "vitest";
import { sha3_512Hex } from "../../src/crypto/sha3.js";
import { domainTextBytes } from "../../src/internal/bytesV1.js";
import { verifyExecutionV1WithIntent } from "../../src/profiles/execution/verificationV1.js";
import {
  createPortableVerificationReportV1,
  type PortableVerificationReportV1,
} from "../../src/reports/portableV1.js";
import { validatePortableVerificationReportV1 } from "../../src/reports/validationV1.js";
import {
  type PublicExecutionTriangulationV1Result,
  triangulatePublicExecutionV1,
} from "../../src/triangulation/executionPublicV1.js";
import matrix from "./fixtures/sourceFailureAggregateMatrixV1.json" with {
  type: "json",
};

type Cell = Readonly<{
  mirror: "resolved" | "transaction_conflict" | "message_conflict";
  source: "not_failed" | "mismatch";
  comparison: "agrees" | "pipeline_conflict";
  consistency: string;
  status: string;
  reason_code: string | null;
}>;

const cells = matrix.execution_cells as Cell[];
const JOB = "11111111-1111-4111-8111-111111111111";
const HASH_A = "a".repeat(128);
const HASH_B = "b".repeat(128);
const TX = "0.0.11@1792033594.000000001";

const evidence = (pipeline_hash = HASH_A) => ({
  available: true,
  contract_version: "1.0.0",
  execution: {
    job_id: JOB,
    program: "sage",
    proof_date: "2026-10-15",
    hedera_network: "testnet",
    pipeline_hash,
  },
  acceptance: {
    digest: HASH_A,
    hcs: {
      transaction_id: "0.0.11@1792033594.1",
      topic_id: "0.0.22",
      sequence_number: 3,
      message_id: "3@0.0.22",
      data_hash_sha3_512: HASH_B,
    },
  },
});

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

function config(cell: Pick<Cell, "mirror" | "comparison">) {
  const fetchImpl = async (raw: URL | RequestInfo): Promise<Response> => {
    const url = new URL(String(raw));
    if (url.pathname.endsWith(`/sage/jobs/${JOB}/standards`))
      return json(
        evidence(cell.comparison === "pipeline_conflict" ? HASH_B : HASH_A),
      );
    if (url.pathname.includes("/topics/"))
      return json({
        topic_id: cell.mirror === "message_conflict" ? "0.0.999" : "0.0.22",
        sequence_number: 3,
        consensus_timestamp: "1792033600.123456789",
        message: "YWJj",
      });
    if (url.pathname.includes("/transactions/"))
      return json({
        transactions: [
          {
            transaction_id: TX,
            result:
              cell.mirror === "transaction_conflict"
                ? "INVALID_SIGNATURE"
                : "SUCCESS",
            consensus_timestamp: "1792033600.123456789",
          },
        ],
      });
    throw new Error(`Unexpected URL: ${url}`);
  };
  return {
    explorer: {
      base_url: "https://explorer.example",
      fetch_impl: fetchImpl as typeof fetch,
    },
    mirror: {
      base_urls: { testnet: "https://mirror.example/api/v1" },
      fetch_impl: fetchImpl as typeof fetch,
    },
  };
}

function input(source: Cell["source"]) {
  const program = source === "mismatch" ? "other" : "sage";
  return {
    evidence: evidence(),
    intent: {
      subject: {
        kind: "execution" as const,
        id: JOB,
        hedera_network: "testnet" as const,
      },
      expected: [],
    },
    profile:
      program === "sage"
        ? ("sage-standards-v1" as const)
        : ("execution-v1" as const),
    expected_program: program,
  };
}

async function run(cell: Pick<Cell, "mirror" | "source" | "comparison">) {
  return triangulatePublicExecutionV1(config(cell), input(cell.source));
}

function build(result: PublicExecutionTriangulationV1Result) {
  return createPortableVerificationReportV1({
    kind: "execution_triangulation",
    result,
    ...(result.plan === null
      ? { source_report: verifyExecutionV1WithIntent(input("not_failed")) }
      : {}),
  });
}

function failedSourceChecks(report: PortableVerificationReportV1): string[] {
  return report.core.findings
    .filter(
      (f) => f.outcome === "fail" && !f.check_id.startsWith("triangulation."),
    )
    .map((f) => f.check_id)
    .sort();
}

function sorted(value: unknown): unknown {
  return Array.isArray(value)
    ? value.map(sorted)
    : value !== null && typeof value === "object"
      ? Object.fromEntries(
          Object.keys(value)
            .sort()
            .map((key) => [
              key,
              sorted((value as Record<string, unknown>)[key]),
            ]),
        )
      : value;
}

/** Re-sign a report with a different recorded execution aggregate. */
function relabel(
  report: PortableVerificationReportV1,
  consistency: string,
  publicExecution: Record<string, unknown> = {},
) {
  const context = report.context as Record<string, Record<string, unknown>>;
  const { report_sha3_512: _digest, ...base } = {
    ...report,
    context: {
      ...context,
      public_execution: { ...context.public_execution, ...publicExecution },
      triangulation: { ...context.triangulation, consistency },
    },
  };
  void _digest;
  return {
    ...base,
    report_sha3_512: sha3_512Hex(
      domainTextBytes(
        "va:portable-verification-report:v1",
        JSON.stringify(sorted(base)),
      ),
    ),
  };
}

const withConsistency = (
  result: PublicExecutionTriangulationV1Result,
  consistency: string,
) =>
  ({
    ...result,
    comparison: { ...result.comparison, consistency },
  }) as PublicExecutionTriangulationV1Result;

describe("execution source failure precedence vectors", () => {
  it("covers every Mirror x source x comparison cell exactly once", () => {
    const axes = matrix.execution_axes;
    expect(cells).toHaveLength(8);
    expect(
      new Set(cells.map((c) => `${c.mirror}/${c.source}/${c.comparison}`)).size,
    ).toBe(8);
    for (const c of cells) {
      expect(axes.mirror).toContain(c.mirror);
      expect(axes.source).toContain(c.source);
      expect(axes.comparison).toContain(c.comparison);
    }
  });

  it.each(
    cells.map(
      (c) => [`${c.mirror} / ${c.source} / ${c.comparison}`, c] as const,
    ),
  )("%s", async (_name, cell) => {
    const result = await run(cell);
    expect(result.status).toBe(cell.status);
    expect(result.reason_code).toBe(cell.reason_code);
    expect(result.comparison?.consistency).toBe(cell.consistency);
    const report = build(result);
    expect(report.context.triangulation).toMatchObject({
      consistency: cell.consistency,
    });
    // A source failure is always reported, including alongside a conflict.
    expect(failedSourceChecks(report)).toEqual(
      cell.source === "mismatch" ? matrix.execution_source_failed_checks : [],
    );
    expect(validatePortableVerificationReportV1(report)).toMatchObject({
      status: "valid",
      reason_code: null,
      aggregate_interpretation: {
        recorded: cell.consistency,
        current: cell.consistency,
        legacy_rule_applied: false,
      },
    });
  });
});

describe("execution source_failed in the builder and validator", () => {
  const sourceFailure = {
    mirror: "resolved",
    source: "mismatch",
    comparison: "agrees",
  } as const;

  it("accepts a source_failed execution result and validates it as current", async () => {
    const report = build(await run(sourceFailure));
    expect(report.context.public_execution).toMatchObject({
      status: "resolved",
      reason_code: "EXECUTION_SOURCE_VERIFICATION_FAILED",
    });
    expect(
      validatePortableVerificationReportV1(report).aggregate_interpretation,
    ).toEqual({
      recorded: "source_failed",
      current: "source_failed",
      legacy_rule_applied: false,
    });
  });

  it("accepts the earlier conflict label for a source failure and discloses it", async () => {
    const report = build(await run(sourceFailure));
    // Releases before 0.4.0 recorded this status and code with the conflict label.
    const earlier = relabel(report, "conflict", {
      status: "conflict",
      reason_code: "EXECUTION_SOURCE_OR_COMPARISON_CONFLICT",
    });
    expect(validatePortableVerificationReportV1(earlier)).toMatchObject({
      status: "valid",
      aggregate_interpretation: {
        recorded: "conflict",
        current: "source_failed",
        legacy_rule_applied: true,
      },
    });
  });

  it("rejects source_failed alongside a comparison conflict", async () => {
    const result = await run({
      ...sourceFailure,
      comparison: "pipeline_conflict",
    });
    expect(() => build(withConsistency(result, "source_failed"))).toThrow(
      "Inconsistent source failure aggregate",
    );
    expect(
      validatePortableVerificationReportV1(
        relabel(build(result), "source_failed"),
      ),
    ).toMatchObject({
      status: "invalid",
      reason_code: "PORTABLE_REPORT_INVALID",
    });
  });

  it("rejects source_failed alongside a failed triangulation finding", async () => {
    const result = await run(sourceFailure);
    const comparison = result.comparison;
    if (!comparison) throw new Error("missing comparison");
    const contradicted = {
      ...result,
      comparison: {
        ...comparison,
        report: {
          ...comparison.report,
          findings: [
            ...comparison.report.findings,
            {
              check_id: "triangulation.carried",
              outcome: "fail" as const,
              reason_code: "MISMATCH",
              observation_ids: [],
            },
          ],
        },
      },
    } as PublicExecutionTriangulationV1Result;
    expect(() => build(contradicted)).toThrow(
      "Inconsistent source failure aggregate",
    );
  });

  it("rejects source_failed or incomplete alongside a Mirror conflict", async () => {
    const both = await run({
      ...sourceFailure,
      mirror: "transaction_conflict",
    });
    expect(both.comparison?.consistency).toBe("conflict");
    expect(() => build(withConsistency(both, "source_failed"))).toThrow();
    const mirrorOnly = await run({
      ...sourceFailure,
      mirror: "transaction_conflict",
      source: "not_failed",
    });
    expect(() => build(withConsistency(mirrorOnly, "incomplete"))).toThrow(
      "Inconsistent execution triangulation aggregate",
    );
    expect(
      validatePortableVerificationReportV1(
        relabel(build(both), "source_failed"),
      ),
    ).toMatchObject({
      status: "invalid",
      reason_code: "PORTABLE_REPORT_INVALID",
    });
    // A report saved before 0.4.0 could record incomplete here; it stays valid
    // and the current rules read it as a conflict.
    expect(
      validatePortableVerificationReportV1(
        relabel(build(mirrorOnly), "incomplete"),
      ),
    ).toMatchObject({
      status: "valid",
      aggregate_interpretation: {
        recorded: "incomplete",
        current: "conflict",
        legacy_rule_applied: true,
      },
    });
  });
});
