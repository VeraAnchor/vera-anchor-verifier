import { describe, expect, it } from "vitest";
import type { VerificationReport } from "../../src/contracts/verification.js";
import { sha3_512Hex } from "../../src/crypto/sha3.js";
import { domainTextBytes } from "../../src/internal/bytesV1.js";
import {
  computeDatasetReconstructionContextDigestV1,
  type DatasetReconstructionContextV1,
} from "../../src/reports/datasetReconstructionContextV1.js";
import {
  createPortableVerificationReportV1,
  type PortableVerificationReportV1,
} from "../../src/reports/portableV1.js";
import {
  comparePortableVerificationReportsV1,
  validatePortableVerificationReportV1,
} from "../../src/reports/validationV1.js";
import type { PublicTriangulationV1Result } from "../../src/triangulation/publicV1.js";
import vectors from "./fixtures/datasetReconstructionContextV1.json" with {
  type: "json",
};

type Vector = {
  id: string;
  context: unknown;
  context_sha3_512?: string;
  valid?: false;
};
const cases = vectors.cases as Vector[];
const CONTEXT = cases.find((entry) => entry.id === "full")
  ?.context as DatasetReconstructionContextV1;

function dataset(kind: "dataset" | "ingest" = "dataset"): VerificationReport {
  const subject = { kind, id: "dataset-1", hedera_network: "testnet" as const };
  return {
    intent: { subject, expected: [] },
    findings: [
      {
        check_id: `${kind}.source_binding`,
        outcome: "pass",
        reason_code: null,
        observation_ids: [`${kind}.source`],
      },
    ],
    observations: [
      {
        id: `${kind}.source`,
        subject,
        source: "local_computation",
        facts: [
          { key: "bundle_digest", state: "available", value: "a".repeat(128) },
        ],
      },
    ],
  };
}

function publicDataset(): PublicTriangulationV1Result {
  const source = dataset();
  return {
    consistency: "consistent",
    relationships: [
      {
        id: "provided_public_record",
        status: "consistent",
        fact_comparisons: [
          { key: "bundle_digest", outcome: "pass", reason_code: null },
        ],
      },
    ],
    report: {
      ...source,
      findings: [
        ...source.findings,
        {
          check_id: "triangulation.provided_public_record.bundle_digest",
          outcome: "pass",
          reason_code: null,
          observation_ids: ["dataset.source"],
        },
      ],
    },
    resolution: {
      public_record: "resolved",
      publication_disclosure: "resolved",
      hedera_mirror: "resolved",
    },
  } as PublicTriangulationV1Result;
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

function resigned(
  report: PortableVerificationReportV1,
  context: Record<string, unknown>,
) {
  const { report_sha3_512: _digest, ...base } = { ...report, context };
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

describe("Dataset reconstruction-context digest vectors", () => {
  it.each(cases.map((entry) => [entry.id, entry] as const))(
    "%s",
    (_id, entry) => {
      if (entry.valid === false) {
        expect(() =>
          computeDatasetReconstructionContextDigestV1(entry.context as never),
        ).toThrow("Invalid Dataset reconstruction context");
      } else {
        expect(
          computeDatasetReconstructionContextDigestV1(entry.context as never),
        ).toBe(entry.context_sha3_512);
      }
    },
  );

  it("separates null from [] and keeps list order significant", () => {
    const digest = (id: string) =>
      cases.find((entry) => entry.id === id)?.context_sha3_512;
    expect(digest("keys_reordered")).toBe(digest("full"));
    expect(
      new Set(
        ["full", "list_order", "not_given", "empty_lists", "flags_flipped"].map(
          digest,
        ),
      ).size,
    ).toBe(5);
  });
});

describe("optional reconstruction-context block in Dataset portable reports", () => {
  it("is added only when supplied, so reports without it keep identical bytes and digest", () => {
    const plain = createPortableVerificationReportV1({
      kind: "verification",
      result: dataset(),
    });
    const omitted = createPortableVerificationReportV1({
      kind: "verification",
      result: dataset(),
      reconstruction_context: undefined,
    } as never);
    expect(omitted).toEqual(plain);
    const nulled = createPortableVerificationReportV1({
      kind: "verification",
      result: dataset(),
      reconstruction_context: null,
    } as never);
    expect(nulled).toEqual(plain);
    expect(plain.context).toEqual({});
  });

  it("records use of the stored context with its trust basis, version and digest, never the rules", () => {
    for (const [kind, result] of [
      ["verification", dataset()],
      ["public_triangulation", publicDataset()],
    ] as const) {
      const report = createPortableVerificationReportV1({
        kind,
        result,
        reconstruction_context: { stored_context_used: true, context: CONTEXT },
      } as never);
      expect(report.context.reconstruction_context).toEqual({
        stored_context_used: true,
        trust: { source: "core_stored", ledger_authenticated: false },
        context_version: 1,
        context_sha3_512: cases[0]?.context_sha3_512,
      });
      expect(JSON.stringify(report)).not.toContain("data/**");
      expect(validatePortableVerificationReportV1(report).status).toBe("valid");
      const plain = createPortableVerificationReportV1({
        kind,
        result,
      } as never);
      expect(report.report_sha3_512).not.toBe(plain.report_sha3_512);
      expect(
        comparePortableVerificationReportsV1(report, plain).differences,
      ).toEqual(["context"]);
    }
  });

  it("records a rebuild that did not use a stored context", () => {
    const report = createPortableVerificationReportV1({
      kind: "verification",
      result: dataset(),
      reconstruction_context: { stored_context_used: false },
    });
    expect(report.context.reconstruction_context).toEqual({
      stored_context_used: false,
      trust: null,
      context_version: null,
      context_sha3_512: null,
    });
    expect(validatePortableVerificationReportV1(report).status).toBe("valid");
  });

  it("rejects the block for non-Dataset reports and malformed input", () => {
    expect(() =>
      createPortableVerificationReportV1({
        kind: "verification",
        result: dataset("ingest"),
        reconstruction_context: { stored_context_used: false },
      }),
    ).toThrow("only for Dataset reports");
    expect(() =>
      createPortableVerificationReportV1({
        kind: "verification",
        result: dataset(),
        reconstruction_context: { stored_context_used: true } as never,
      }),
    ).toThrow("Invalid Dataset reconstruction context");
    expect(() =>
      createPortableVerificationReportV1({
        kind: "verification",
        result: dataset(),
        reconstruction_context: {
          stored_context_used: false,
          context: CONTEXT,
        } as never,
      }),
    ).toThrow("Invalid Dataset reconstruction context");
    expect(() =>
      createPortableVerificationReportV1({
        kind: "verification",
        result: dataset(),
        reconstruction_context: {
          stored_context_used: true,
          context: { ...CONTEXT, context_version: 2 },
        } as never,
      }),
    ).toThrow("Invalid Dataset reconstruction context");
  });

  it("validates saved blocks strictly", () => {
    const report = createPortableVerificationReportV1({
      kind: "verification",
      result: dataset(),
      reconstruction_context: { stored_context_used: true, context: CONTEXT },
    });
    const block = report.context.reconstruction_context as Record<
      string,
      unknown
    >;
    const variants: Record<string, unknown>[] = [
      {
        ...block,
        trust: { source: "core_stored", ledger_authenticated: true },
      },
      { ...block, trust: { source: "ledger", ledger_authenticated: false } },
      { ...block, context_version: 2 },
      { ...block, context_sha3_512: "A".repeat(128) },
      { ...block, stored_context_used: false },
      { ...block, rules: { include_globs: [] } },
      {
        stored_context_used: false,
        trust: null,
        context_version: 1,
        context_sha3_512: null,
      },
    ];
    expect(
      validatePortableVerificationReportV1(
        resigned(report, { ...report.context }),
      ).status,
    ).toBe("valid");
    for (const variant of variants) {
      expect(
        validatePortableVerificationReportV1(
          resigned(report, {
            ...report.context,
            reconstruction_context: variant,
          }),
        ),
      ).toMatchObject({
        status: "invalid",
        reason_code: "PORTABLE_REPORT_INVALID",
      });
    }
    const ingest = createPortableVerificationReportV1({
      kind: "verification",
      result: dataset("ingest"),
    });
    expect(
      validatePortableVerificationReportV1(
        resigned(ingest, { reconstruction_context: block }),
      ),
    ).toMatchObject({
      status: "invalid",
      reason_code: "PORTABLE_REPORT_INVALID",
    });
  });
});
