import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  VerificationFinding,
  VerificationObservation,
  VerificationReport,
} from "../../src/contracts/verification.js";
import { sha3_512Hex } from "../../src/crypto/sha3.js";
import { domainTextBytes } from "../../src/internal/bytesV1.js";
import {
  VERIFICATION_POLICY_SCHEMA_VERSION,
  type VerificationPolicyV1,
} from "../../src/policy/contractV1.js";
import { assessPortableVerificationPolicyV1 } from "../../src/policy/evaluateV1.js";
import type { IngestV1ReceiptComputed } from "../../src/profiles/ingest/v1.js";
import { verifyIngestV1Receipt } from "../../src/profiles/ingest/v1.js";
import {
  createPortableVerificationReportV1,
  type PortableVerificationReportV1,
} from "../../src/reports/portableV1.js";
import { validatePortableVerificationReportV1 } from "../../src/reports/validationV1.js";
import type { AuthorizedHcsObservationsV1Result } from "../../src/resolvers/authorizedObservationV1.js";
import { resolveAuthorizedHcsObservationsV1 } from "../../src/resolvers/authorizedObservationV1.js";
import { resolveAuthorizedAnchorRequestV1 } from "../../src/resolvers/coreAnchorRequestV1.js";
import {
  type ExplorerPublishedEvidenceV1,
  resolveExplorerDatasetPublicationV1,
} from "../../src/resolvers/explorerPublicationV1.js";
import {
  resolveHederaMessageV1,
  resolveHederaPublicationV1,
} from "../../src/resolvers/hederaMirrorV1.js";
import { triangulateAuthorizedDatasetV1 } from "../../src/triangulation/authorizedDatasetV1.js";
import { triangulateAuthorizedIngestV1 } from "../../src/triangulation/authorizedIngestV1.js";
import { compareEvidenceTriangulationV1 } from "../../src/triangulation/compareV1.js";
import { evaluateIngestPayloadAnchorV1 } from "../../src/triangulation/ingestPayloadAnchorV1.js";
import { triangulateDatasetV1 } from "../../src/triangulation/publicV1.js";
import {
  verifyDatasetV1WithIntent,
  verifyIngestV1WithIntent,
} from "../../src/verification/sourceIntentV1.js";
import {
  ANCHOR_REQUEST_REF,
  neutralPayloadAnchorV1,
  resolvedAnchorRequestV1,
} from "./fixtures/payloadAnchorStubV1.js";
import matrix from "./fixtures/sourceFailureAggregateMatrixV1.json" with {
  type: "json",
};

vi.mock("../../src/verification/sourceIntentV1.js", () => ({
  verifyDatasetV1WithIntent: vi.fn(),
  verifyIngestV1WithIntent: vi.fn(),
}));
vi.mock("../../src/resolvers/authorizedObservationV1.js", () => ({
  resolveAuthorizedHcsObservationsV1: vi.fn(),
}));
// Public triangulation's Explorer and Mirror resolvers, for the invalid-resolution cells.
vi.mock("../../src/resolvers/explorerPublicationV1.js", () => ({
  resolveExplorerDatasetPublicationV1: vi.fn(),
  resolveExplorerIngestPublicationV1: vi.fn(),
}));
vi.mock("../../src/resolvers/hederaMirrorV1.js", async (original) => {
  const actual =
    await original<typeof import("../../src/resolvers/hederaMirrorV1.js")>();
  return { ...actual, resolveHederaPublicationV1: vi.fn() };
});
// Ingest's committed receipt is Core's stored anchor payload. The payload-anchor checks have their
// own decision matrix; here they are a neutral complete result so this matrix stays unchanged.
vi.mock("../../src/resolvers/coreAnchorRequestV1.js", () => ({
  resolveAuthorizedAnchorRequestV1: vi.fn(),
}));
vi.mock(
  "../../src/triangulation/ingestPayloadAnchorV1.js",
  async (original) => {
    const actual =
      await original<
        typeof import("../../src/triangulation/ingestPayloadAnchorV1.js")
      >();
    return { ...actual, evaluateIngestPayloadAnchorV1: vi.fn() };
  },
);
vi.mock("../../src/profiles/ingest/v1.js", async (original) => {
  const actual =
    await original<typeof import("../../src/profiles/ingest/v1.js")>();
  return { ...actual, verifyIngestV1Receipt: vi.fn() };
});

type Source = "pass" | "mismatch" | "check_failed" | "not_provided";
type Registry = "consistent" | "contradiction" | "unavailable";
type Observation = "corroborated" | "contradicted" | "unavailable";
type Cell = Readonly<{
  source: Source;
  registry: Registry;
  observation: Observation;
  consistency: string;
}>;

const NETWORK = "testnet" as const;
const DIGEST = "b".repeat(128);
const OTHER_DIGEST = "9".repeat(128);
const FINGERPRINT = "a".repeat(128);
const ROOT = "c".repeat(128);
const BUNDLE = "d".repeat(128);
const IDEM = "e".repeat(128);
const CORE = Object.freeze({
  base_url: "https://core.example.test",
  auth_provider: { authorize: vi.fn() },
});

function f(
  check_id: string,
  outcome: VerificationFinding["outcome"],
  reason_code: string | null,
  ids: string[],
): VerificationFinding {
  return Object.freeze({
    check_id,
    outcome,
    reason_code,
    observation_ids: Object.freeze(ids),
  });
}

function available(key: string, value: string | number | null) {
  return Object.freeze({ key, state: "available" as const, value });
}

function sourceFindings(
  prefix: "dataset" | "ingest",
  source: Source,
  receipt: boolean,
): VerificationFinding[] {
  const ids = [`${prefix}.source`, `${prefix}.bundle`];
  const out = [
    source === "mismatch"
      ? f(`${prefix}.source_binding`, "fail", "SOURCE_MISMATCH", ids)
      : source === "not_provided"
        ? f(
            `${prefix}.source_binding`,
            "indeterminate",
            "SOURCE_NOT_PROVIDED",
            ids,
          )
        : f(`${prefix}.source_binding`, "pass", null, ids),
    source === "check_failed"
      ? f(`${prefix}.bundle_consistency`, "fail", "BUNDLE_MISMATCH", [
          `${prefix}.bundle`,
        ])
      : f(`${prefix}.bundle_consistency`, "pass", null, [`${prefix}.bundle`]),
    source === "pass"
      ? f("intent.subject", "pass", null, ids)
      : f(
          "intent.subject",
          "indeterminate",
          "SOURCE_BINDING_NOT_ESTABLISHED",
          ids,
        ),
  ];
  if (prefix === "ingest") {
    out.splice(
      2,
      0,
      receipt
        ? f("ingest.receipt_binding", "pass", null, [
            "ingest.bundle",
            "ingest.receipt",
          ])
        : f(
            "ingest.receipt_binding",
            "indeterminate",
            "RECEIPT_NOT_SUPPLIED",
            [],
          ),
    );
  }
  return out;
}

function datasetSource(source: Source): VerificationReport {
  const subject = Object.freeze({
    kind: "dataset" as const,
    id: "research.dataset.v1",
  });
  return Object.freeze({
    intent: Object.freeze({
      subject: { ...subject, hedera_network: NETWORK },
      expected: Object.freeze([]),
    }),
    observations: Object.freeze([
      Object.freeze({
        id: "dataset.source",
        subject,
        source: "local_computation" as const,
        facts: Object.freeze([available("source_file_or_item_count", 1)]),
      }),
      Object.freeze({
        id: "dataset.bundle",
        subject,
        source: "local_computation" as const,
        facts: Object.freeze([available("dataset_fingerprint", FINGERPRINT)]),
      }),
    ]),
    findings: Object.freeze(sourceFindings("dataset", source, false)),
  });
}

function ingestSource(source: Source, receipt: boolean): VerificationReport {
  const subject = Object.freeze({
    kind: "ingest" as const,
    id: "research.ingest",
  });
  return Object.freeze({
    intent: Object.freeze({
      subject: { ...subject, hedera_network: NETWORK },
      expected: Object.freeze([]),
    }),
    observations: Object.freeze([
      Object.freeze({
        id: "ingest.source",
        subject,
        source: "local_computation" as const,
        facts: Object.freeze([
          available("source_file_or_item_count", 2),
          available("source_total_bytes", 25),
          available("source_merkle_root", ROOT),
        ]),
      }),
      Object.freeze({
        id: "ingest.bundle",
        subject,
        source: "local_computation" as const,
        facts: Object.freeze([
          available("bundle_digest", BUNDLE),
          available("idempotency_key", IDEM),
          available("declared_file_or_item_count", 2),
          available("declared_total_bytes", 25),
          available("fingerprint", FINGERPRINT),
        ]),
      }),
      ...(receipt
        ? [
            Object.freeze({
              id: "ingest.receipt",
              subject: { ...subject, hedera_network: NETWORK },
              source: "provided_evidence" as const,
              facts: Object.freeze([
                available("receipt_id_recomputed", "f".repeat(128)),
                available("receipt_declared_network", null),
              ]),
            }),
          ]
        : []),
    ]),
    findings: Object.freeze(sourceFindings("ingest", source, receipt)),
  });
}

function message(
  kind: "dataset" | "ingest",
  source: "authorized_service" | "hedera_mirror",
  digest: string,
): VerificationObservation {
  const authorized = source === "authorized_service";
  return Object.freeze({
    id: `${kind}.${authorized ? "authorized_core" : "hedera_mirror"}`,
    subject: Object.freeze({
      kind,
      id: kind === "dataset" ? "research.dataset.v1" : "research.ingest",
      hedera_network: NETWORK,
    }),
    source,
    facts: Object.freeze([
      available(
        authorized ? "publication.topic_id" : "hedera.topic_id",
        "0.0.12345",
      ),
      available(
        authorized ? "publication.sequence_number" : "hedera.sequence_number",
        7,
      ),
      available("publication.message_sha3_512", digest),
      available("publication.message_bytes", 256),
    ]),
  });
}

function resolution(
  kind: "dataset" | "ingest",
  payload: unknown,
  observation: Observation,
): AuthorizedHcsObservationsV1Result {
  return {
    core: {
      status: "resolved",
      reason_code: null,
      evidence: {
        acquisition: {
          resolver_id: "core.authorized-hcs.v1",
          access_context: "authorized",
          retrieval_provider: "vera_anchor_core",
          decryption_method: "service_assisted",
          recoverability: "service_dependent",
        },
        hedera_network: NETWORK,
        topic: { name: "topic", topic_id: "0.0.12345", key_version: 1 },
        encryption: { topic_key_version: 1, user_key_version: 1 },
        tx: {
          id: "tx-row",
          message_id: "7@0.0.12345",
          transaction_id: "0.0.123@1793836800.000000001",
          sequence_number: 7,
          consensus_timestamp: "1793836800.000000001",
          status: "SUCCESS",
          mirror_verified: true,
          mirror_verified_at: null,
        },
        core_hash_observation: { expected: null, computed: null },
        message_binding: {
          schema_version: "vera.hcs-message-binding.v1",
          algorithm: "sha3-512",
          message_sha3_512: DIGEST,
          message_bytes: 256,
        },
        payload_included: true,
        payload,
      },
    },
    authorized_observation: message(kind, "authorized_service", DIGEST),
    mirror:
      observation === "unavailable"
        ? {
            status: "unavailable",
            reason_code: "MIRROR_UNAVAILABLE",
            observation: null,
          }
        : {
            status: "resolved",
            reason_code: null,
            observation: message(
              kind,
              "hedera_mirror",
              observation === "contradicted" ? OTHER_DIGEST : DIGEST,
            ),
          },
    mirror_resolution:
      observation === "unavailable" ? "unavailable" : "resolved",
  } as AuthorizedHcsObservationsV1Result;
}

function datasetPayload(registry: Registry): unknown {
  if (registry === "unavailable") return null;
  return {
    _type: "core.dataset_registry.event.v1",
    event: "dataset_version.created",
    entity_id: "research.dataset.v1@3",
    ts: "2026-11-05T00:00:00.000Z",
    hedera_network: NETWORK,
    payload: {
      dataset_version_id: "11111111-1111-4111-8111-111111111111",
      dataset_key: "research.dataset.v1",
      version: 3,
      dataset_fingerprint:
        registry === "contradiction" ? "f".repeat(128) : FINGERPRINT,
      manifest_hash: "d".repeat(128),
      schema_hash: "e".repeat(128),
    },
  };
}

function receipt(registry: Registry): IngestV1ReceiptComputed {
  return Object.freeze({
    hedera_network: null,
    object_key: "research.ingest",
    object_kind: "file_set",
    program: null,
    version_label: null,
    receipt_id: "f".repeat(128),
    idempotency_key: IDEM,
    fingerprint: registry === "contradiction" ? "0".repeat(128) : FINGERPRINT,
    bundle_digest: BUNDLE,
    merkle_root: ROOT,
    item_count: 2,
    total_bytes: 25,
    receipt_anchor_id: null,
    receipt_anchor_hash: null,
    receipt_leaf_id: null,
    receipt_leaf_hash: null,
    receipt_payload_hash: null,
    receipt_hcs_transaction_id: null,
    receipt_hcs_message_id: null,
    root_anchor_id: null,
    root_anchor_hash: null,
    root_id: null,
    anchored_root_hash: null,
    root_hcs_transaction_id: null,
    root_hcs_message_id: null,
  });
}

async function runDataset(cell: Cell) {
  vi.mocked(verifyDatasetV1WithIntent).mockResolvedValue(
    datasetSource(cell.source),
  );
  vi.mocked(resolveAuthorizedHcsObservationsV1).mockResolvedValue(
    resolution("dataset", datasetPayload(cell.registry), cell.observation),
  );
  return triangulateAuthorizedDatasetV1({ core: CORE }, {
    bundle: {},
    files: [],
    intent: {
      subject: {
        kind: "dataset",
        id: "research.dataset.v1",
        hedera_network: NETWORK,
      },
      expected: [],
    },
    hcs_reference: { message_id: "7@0.0.12345" },
  } as never);
}

async function runIngest(
  cell: Cell,
  override: (
    base: AuthorizedHcsObservationsV1Result,
  ) => AuthorizedHcsObservationsV1Result = (base) => base,
) {
  vi.mocked(verifyIngestV1WithIntent).mockImplementation(async (value) =>
    ingestSource(cell.source, value.receipt !== undefined),
  );
  const committed =
    cell.registry === "unavailable"
      ? null
      : { v: "v1", kind: "ingest_receipt", mode: "register_and_anchor" };
  vi.mocked(resolveAuthorizedAnchorRequestV1).mockResolvedValue(
    resolvedAnchorRequestV1(committed),
  );
  vi.mocked(resolveAuthorizedHcsObservationsV1).mockResolvedValue(
    override(resolution("ingest", committed, cell.observation)),
  );
  vi.mocked(verifyIngestV1Receipt).mockReturnValue({
    ok: true,
    mismatches: [],
    computed: receipt(cell.registry),
  });
  return triangulateAuthorizedIngestV1({ core: {} as never }, {
    intent: {
      subject: {
        kind: "ingest",
        id: "research.ingest",
        hedera_network: NETWORK,
      },
      expected: [],
    },
    bundle: {},
    material: { kind: "json", value: {} },
    anchor_request: ANCHOR_REQUEST_REF,
    hcs_reference: { message_id: "7@0.0.12345" },
  } as never);
}

const cells = matrix.cells as Cell[];
const label = (cell: Cell) =>
  `source=${cell.source} registry=${cell.registry} observation=${cell.observation}`;
const failedSourceChecks = (report: VerificationReport) =>
  report.findings
    .filter(
      (entry) =>
        entry.outcome === "fail" &&
        !entry.check_id.startsWith("triangulation."),
    )
    .map((entry) => entry.check_id);
const expectedSourceChecks = (cell: Cell, prefix: string) =>
  cell.source === "mismatch"
    ? [`${prefix}.source_binding`]
    : cell.source === "check_failed"
      ? [`${prefix}.bundle_consistency`]
      : [];

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(evaluateIngestPayloadAnchorV1).mockResolvedValue(
    neutralPayloadAnchorV1(),
  );
});

describe("source failure aggregate matrix", () => {
  it("covers every source x registry x observation cell", () => {
    expect(cells).toHaveLength(36);
    expect(new Set(cells.map(label)).size).toBe(36);
  });

  for (const [kind, run, prefix] of [
    ["authorized_dataset_triangulation", runDataset, "dataset"],
    ["authorized_ingest_triangulation", runIngest, "ingest"],
  ] as const) {
    describe(kind, () => {
      it.each(cells.map((cell) => [label(cell), cell] as const))(
        "%s",
        async (_name, cell) => {
          const out = await run(cell);
          expect(out.consistency).toBe(cell.consistency);
          // Source findings are always reported, including alongside a conflict.
          expect(failedSourceChecks(out.report)).toEqual(
            expectedSourceChecks(cell, prefix),
          );
          const portable = createPortableVerificationReportV1({
            kind,
            result: out,
          } as never);
          expect(portable.context).toMatchObject({
            consistency: cell.consistency,
          });
          expect(validatePortableVerificationReportV1(portable)).toMatchObject({
            status: "valid",
            reason_code: null,
            aggregate_interpretation: {
              recorded: cell.consistency,
              current: cell.consistency,
              legacy_rule_applied: false,
            },
          });
        },
        15_000,
      );
    });
  }
});

describe("source failure is distinct from conflict", () => {
  it("compareEvidenceTriangulationV1 reports a failed source check without contradiction as source_failed", () => {
    const source = datasetSource("mismatch");
    const out = compareEvidenceTriangulationV1({
      source_report: source,
      observations: Object.freeze([]),
      relationships: Object.freeze([]),
    });
    expect(out.consistency).toBe("source_failed");
  });

  it("treats a failed triangulation finding carried in the source report as a contradiction", () => {
    const source = datasetSource("pass");
    const out = compareEvidenceTriangulationV1({
      source_report: {
        ...source,
        findings: [
          ...source.findings,
          f(
            "triangulation.authorized_hedera.message_sha3_512",
            "fail",
            "FACT_MISMATCH",
            [],
          ),
        ],
      },
      observations: Object.freeze([]),
      relationships: Object.freeze([]),
    });
    expect(out.consistency).toBe("conflict");
  });

  it("never reports source_failed while unavailable evidence alone leaves the aggregate incomplete", async () => {
    const out = await runDataset({
      source: "pass",
      registry: "unavailable",
      observation: "unavailable",
      consistency: "incomplete",
    });
    expect(out.consistency).toBe("incomplete");
  });

  it("rejects a builder result that labels a contradiction as source_failed", async () => {
    const out = await runDataset({
      source: "mismatch",
      registry: "contradiction",
      observation: "corroborated",
      consistency: "conflict",
    });
    expect(() =>
      createPortableVerificationReportV1({
        kind: "authorized_dataset_triangulation",
        result: { ...out, consistency: "source_failed" },
      }),
    ).toThrow("Inconsistent authorized Dataset aggregate");
  });

  it("rejects a builder result that labels a source failure as conflict", async () => {
    const out = await runIngest({
      source: "mismatch",
      registry: "consistent",
      observation: "corroborated",
      consistency: "source_failed",
    });
    expect(() =>
      createPortableVerificationReportV1({
        kind: "authorized_ingest_triangulation",
        result: { ...out, consistency: "conflict" },
      }),
    ).toThrow("Inconsistent authorized Ingest aggregate");
  });

  it("propagates a source verifier error instead of producing an aggregate", async () => {
    vi.mocked(verifyDatasetV1WithIntent).mockRejectedValue(
      new TypeError("Dataset source path is not producer-canonical"),
    );
    vi.mocked(resolveAuthorizedHcsObservationsV1).mockResolvedValue(
      resolution("dataset", datasetPayload("consistent"), "corroborated"),
    );
    await expect(runDatasetRaw()).rejects.toThrow("producer-canonical");
  });
});

function publicTriangulation(fingerprint: string) {
  const source = datasetSource("mismatch");
  const compared = compareEvidenceTriangulationV1({
    source_report: source,
    observations: [
      {
        id: "dataset.public_record",
        subject: source.intent.subject,
        source: "public_record",
        facts: [available("dataset.fingerprint", fingerprint)],
      },
    ],
    relationships: [
      {
        id: "provided_public_record",
        left_observation_id: "dataset.bundle",
        right_observation_id: "dataset.public_record",
        comparisons: [
          {
            key: "dataset_fingerprint",
            left_key: "dataset_fingerprint",
            right_key: "dataset.fingerprint",
          },
        ],
      },
    ],
  });
  return {
    ...compared,
    resolution: {
      public_record: "resolved",
      publication_disclosure: "unavailable",
      hedera_mirror: "not_requested",
    },
  } as const;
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

/** Re-sign a relabelled report so only the aggregate rule, not the digest, can reject it. */
function relabel(report: PortableVerificationReportV1, consistency: string) {
  const { report_sha3_512: _digest, ...base } = {
    ...report,
    context: { ...report.context, consistency },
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

describe("source_failed in public triangulation, validation and policy", () => {
  it("builds and validates a public source_failed report and denies it under policy", () => {
    const result = publicTriangulation(FINGERPRINT);
    expect(result.consistency).toBe("source_failed");
    expect(result.relationships.map((entry) => entry.status)).toEqual([
      "consistent",
    ]);
    const portable = createPortableVerificationReportV1({
      kind: "public_triangulation",
      result,
    });
    expect(
      validatePortableVerificationReportV1(portable).aggregate_interpretation,
    ).toEqual({
      recorded: "source_failed",
      current: "source_failed",
      legacy_rule_applied: false,
    });
    const decision = assessPortableVerificationPolicyV1(portable, {
      schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
      subject: portable.core.intent.subject,
      report_kind: "public_triangulation",
      required_checks: ["dataset.bundle_consistency"],
    });
    expect(decision.decision).toBe("deny");
    expect(decision.requirements).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          key: "verification.public_evidence",
          outcome: "fail",
        }),
      ]),
    );
  });

  it("keeps a public contradiction a conflict even when the source also failed", () => {
    const result = publicTriangulation("f".repeat(128));
    expect(result.consistency).toBe("conflict");
    expect(() =>
      createPortableVerificationReportV1({
        kind: "public_triangulation",
        result: { ...result, consistency: "source_failed" },
      }),
    ).toThrow("Inconsistent source failure aggregate");
    const portable = createPortableVerificationReportV1({
      kind: "public_triangulation",
      result,
    });
    expect(
      validatePortableVerificationReportV1(relabel(portable, "source_failed")),
    ).toMatchObject({
      status: "invalid",
      reason_code: "PORTABLE_REPORT_INVALID",
    });
  });

  it("rejects source_failed when no source check failed", async () => {
    const out = await runDataset({
      source: "pass",
      registry: "consistent",
      observation: "unavailable",
      consistency: "incomplete",
    });
    const portable = createPortableVerificationReportV1({
      kind: "authorized_dataset_triangulation",
      result: out,
    });
    expect(
      validatePortableVerificationReportV1(relabel(portable, "source_failed")),
    ).toMatchObject({
      status: "invalid",
      reason_code: "PORTABLE_REPORT_INVALID",
    });
  });

  it("accepts the earlier conflict label for an authorized Dataset source failure but not for Ingest", async () => {
    const cell = {
      source: "mismatch",
      registry: "consistent",
      observation: "corroborated",
      consistency: "source_failed",
    } as const;
    const dataset = createPortableVerificationReportV1({
      kind: "authorized_dataset_triangulation",
      result: await runDataset(cell),
    });
    expect(
      validatePortableVerificationReportV1(relabel(dataset, "conflict")).status,
    ).toBe("valid");
    const ingest = createPortableVerificationReportV1({
      kind: "authorized_ingest_triangulation",
      result: await runIngest(cell),
    });
    expect(
      validatePortableVerificationReportV1(relabel(ingest, "conflict")),
    ).toMatchObject({
      status: "invalid",
      reason_code: "PORTABLE_REPORT_INVALID",
    });
  });

  it("denies an authorized source_failed report through the authorized evidence requirement", async () => {
    const out = await runDataset({
      source: "mismatch",
      registry: "consistent",
      observation: "corroborated",
      consistency: "source_failed",
    });
    const portable = createPortableVerificationReportV1({
      kind: "authorized_dataset_triangulation",
      result: out,
    });
    const decision = assessPortableVerificationPolicyV1(portable, {
      schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
      subject: portable.core.intent.subject,
      report_kind: "authorized_dataset_triangulation",
      required_checks: ["dataset.bundle_consistency"],
    });
    expect(decision.decision).toBe("deny");
    expect(decision.requirements).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          key: "verification.authorized_evidence",
          outcome: "fail",
        }),
      ]),
    );
  });
});

function runDatasetRaw() {
  return triangulateAuthorizedDatasetV1({ core: CORE }, {
    bundle: {},
    files: [],
    intent: {
      subject: {
        kind: "dataset",
        id: "research.dataset.v1",
        hedera_network: NETWORK,
      },
      expected: [],
    },
    hcs_reference: { message_id: "7@0.0.12345" },
  } as never);
}

type ResolutionOverride = (
  base: AuthorizedHcsObservationsV1Result,
) => AuthorizedHcsObservationsV1Result;
const mirrorConflict: ResolutionOverride = (base) =>
  ({
    ...base,
    mirror: {
      status: "conflict",
      reason_code: "MIRROR_MESSAGE_SCOPE_MISMATCH",
      observation: null,
    },
    mirror_resolution: "conflict",
  }) as AuthorizedHcsObservationsV1Result;
const coreDenied: ResolutionOverride = (base) =>
  ({
    ...base,
    core: {
      status: "forbidden",
      reason_code: "CORE_FORBIDDEN",
      evidence: null,
    },
    authorized_observation: null,
    mirror: null,
    mirror_resolution: "not_resolved",
  }) as AuthorizedHcsObservationsV1Result;

async function runDatasetWith(
  source: Source,
  override: ResolutionOverride,
  payload = datasetPayload("consistent"),
) {
  vi.mocked(verifyDatasetV1WithIntent).mockResolvedValue(datasetSource(source));
  vi.mocked(resolveAuthorizedHcsObservationsV1).mockResolvedValue(
    override(resolution("dataset", payload, "corroborated")),
  );
  return runDatasetRaw();
}

function buildAndValidate(
  kind: "authorized_dataset_triangulation" | "authorized_ingest_triangulation",
  result: unknown,
) {
  const portable = createPortableVerificationReportV1({
    kind,
    result,
  } as never);
  expect(validatePortableVerificationReportV1(portable)).toMatchObject({
    status: "valid",
    reason_code: null,
  });
  return portable;
}

describe("resolver contradictions and denial combined with source failure", () => {
  it.each([
    ["Mirror conflict", "mismatch", mirrorConflict, undefined, "conflict"],
    ["Mirror conflict", "pass", mirrorConflict, undefined, "conflict"],
    // A malformed registry event is unusable evidence, never a contradiction.
    [
      "malformed registry event",
      "mismatch",
      (base: AuthorizedHcsObservationsV1Result) => base,
      "invalid",
      "source_failed",
    ],
    [
      "authorized Core denied",
      "mismatch",
      coreDenied,
      undefined,
      "source_failed",
    ],
    ["authorized Core denied", "pass", coreDenied, undefined, "incomplete"],
  ] as const)(
    "%s with source %s is %s",
    async (_name, source, override, payload, expected) => {
      const body =
        payload === "invalid"
          ? {
              ...(datasetPayload("consistent") as Record<string, unknown>),
              payload: {
                ...(
                  datasetPayload("consistent") as {
                    payload: Record<string, unknown>;
                  }
                ).payload,
                dataset_fingerprint: "not-a-digest",
              },
            }
          : undefined;
      const out = await runDatasetWith(
        source,
        override,
        body ?? datasetPayload("consistent"),
      );
      expect(out.consistency).toBe(expected);
      expect(failedSourceChecks(out.report)).toEqual(
        source === "mismatch" ? ["dataset.source_binding"] : [],
      );
      buildAndValidate("authorized_dataset_triangulation", out);
    },
  );

  it("treats a failed Ingest receipt binding as a source failure", async () => {
    vi.mocked(verifyIngestV1WithIntent).mockImplementation(async (value) => {
      const report = ingestSource("pass", value.receipt !== undefined);
      return {
        ...report,
        findings: report.findings.map((entry) =>
          entry.check_id === "ingest.receipt_binding"
            ? f(
                "ingest.receipt_binding",
                "fail",
                "RECEIPT_OR_BINDING_MISMATCH",
                ["ingest.bundle", "ingest.receipt"],
              )
            : entry,
        ),
      };
    });
    vi.mocked(resolveAuthorizedAnchorRequestV1).mockResolvedValue(
      resolvedAnchorRequestV1({
        v: "v1",
        kind: "ingest_receipt",
        mode: "register_and_anchor",
      }),
    );
    vi.mocked(resolveAuthorizedHcsObservationsV1).mockResolvedValue(
      resolution(
        "ingest",
        { v: "v1", kind: "ingest_receipt", mode: "register_and_anchor" },
        "corroborated",
      ),
    );
    vi.mocked(verifyIngestV1Receipt).mockReturnValue({
      ok: true,
      mismatches: [],
      computed: receipt("consistent"),
    });
    const out = await triangulateAuthorizedIngestV1({ core: {} as never }, {
      intent: {
        subject: {
          kind: "ingest",
          id: "research.ingest",
          hedera_network: NETWORK,
        },
        expected: [],
      },
      bundle: {},
      material: { kind: "json", value: {} },
      anchor_request: ANCHOR_REQUEST_REF,
      hcs_reference: { message_id: "7@0.0.12345" },
    } as never);
    expect(out.consistency).toBe("source_failed");
    buildAndValidate("authorized_ingest_triangulation", out);
  });
});

describe("labels accepted from reports saved before source_failed", () => {
  const mismatch = {
    source: "mismatch",
    registry: "consistent",
    observation: "corroborated",
    consistency: "source_failed",
  } as const;

  const interpretation = (
    report: PortableVerificationReportV1,
    recorded: string,
  ) => validatePortableVerificationReportV1(relabel(report, recorded));

  it("discloses which earlier rule accepted each legacy label", async () => {
    const dataset = buildAndValidate(
      "authorized_dataset_triangulation",
      await runDataset(mismatch),
    );
    const ingest = buildAndValidate(
      "authorized_ingest_triangulation",
      await runIngest(mismatch),
    );
    const partial = buildAndValidate(
      "authorized_ingest_triangulation",
      await runIngest({ ...mismatch, observation: "unavailable" }),
    );
    const notEstablished = buildAndValidate(
      "authorized_dataset_triangulation",
      await runDataset({
        source: "not_provided",
        registry: "consistent",
        observation: "corroborated",
        consistency: "incomplete",
      }),
    );
    for (const [report, recorded, current] of [
      [dataset, "conflict", "source_failed"],
      [dataset, "consistent", "source_failed"],
      [ingest, "consistent", "source_failed"],
      [partial, "incomplete", "source_failed"],
      [notEstablished, "consistent", "incomplete"],
    ] as const) {
      expect(interpretation(report, recorded)).toMatchObject({
        status: "valid",
        aggregate_interpretation: {
          recorded,
          current,
          legacy_rule_applied: true,
        },
      });
    }
    // The current label is never reported as a legacy interpretation.
    for (const [report, current] of [
      [dataset, "source_failed"],
      [ingest, "source_failed"],
      [partial, "source_failed"],
      [notEstablished, "incomplete"],
    ] as const) {
      expect(
        validatePortableVerificationReportV1(report).aggregate_interpretation,
      ).toEqual({ recorded: current, current, legacy_rule_applied: false });
    }
  });

  it("denies legacy consistent or incomplete labels for a source failure with source-failure codes", async () => {
    const dataset = buildAndValidate(
      "authorized_dataset_triangulation",
      await runDataset(mismatch),
    );
    const partial = buildAndValidate(
      "authorized_ingest_triangulation",
      await runIngest({ ...mismatch, observation: "unavailable" }),
    );
    for (const [report, recorded] of [
      [dataset, "consistent"],
      [partial, "incomplete"],
    ] as const) {
      const decision = assessPortableVerificationPolicyV1(
        relabel(report, recorded),
        {
          schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
          subject: report.core.intent.subject,
          report_kind: report.kind,
          required_checks: [
            report.kind === "authorized_ingest_triangulation"
              ? "ingest.receipt_binding"
              : "dataset.bundle_consistency",
          ],
        } as VerificationPolicyV1,
      );
      expect(decision.decision).toBe("deny");
      expect(decision.reason_codes).toEqual(
        expect.arrayContaining([
          "POLICY_AUTHORIZED_EVIDENCE_SOURCE_FAILED",
          "POLICY_SOURCE_VERIFICATION_FAILED",
        ]),
      );
      expect(
        decision.reason_codes.some((code) => code.includes("CONFLICT")),
      ).toBe(false);
    }
  });

  it("omits the interpretation for kinds without an aggregate and for invalid reports", async () => {
    const out = await runDataset(mismatch);
    const plain = createPortableVerificationReportV1({
      kind: "verification",
      result: out.report,
    });
    const validity = validatePortableVerificationReportV1(plain);
    expect(validity.status).toBe("valid");
    expect(validity).not.toHaveProperty("aggregate_interpretation");
    const tampered = {
      ...buildAndValidate("authorized_dataset_triangulation", out),
      report_sha3_512: "0".repeat(128),
    };
    expect(validatePortableVerificationReportV1(tampered)).not.toHaveProperty(
      "aggregate_interpretation",
    );
  });

  it("keeps the pre-0.3.2 label (source findings ignored) valid for Dataset and Ingest", async () => {
    const dataset = buildAndValidate(
      "authorized_dataset_triangulation",
      await runDataset(mismatch),
    );
    expect(
      validatePortableVerificationReportV1(relabel(dataset, "consistent"))
        .status,
    ).toBe("valid");
    const ingest = buildAndValidate(
      "authorized_ingest_triangulation",
      await runIngest(mismatch),
    );
    expect(
      validatePortableVerificationReportV1(relabel(ingest, "consistent"))
        .status,
    ).toBe("valid");
    const partial = buildAndValidate(
      "authorized_ingest_triangulation",
      await runIngest({ ...mismatch, observation: "unavailable" }),
    );
    expect(
      validatePortableVerificationReportV1(relabel(partial, "incomplete"))
        .status,
    ).toBe("valid");
    expect(
      validatePortableVerificationReportV1(relabel(partial, "consistent")),
    ).toMatchObject({
      status: "invalid",
      reason_code: "PORTABLE_REPORT_INVALID",
    });
  });

  it("keeps consistent valid for a complete result whose source check is not established", async () => {
    const out = await runDataset({
      source: "not_provided",
      registry: "consistent",
      observation: "corroborated",
      consistency: "incomplete",
    });
    const portable = buildAndValidate("authorized_dataset_triangulation", out);
    expect(
      validatePortableVerificationReportV1(relabel(portable, "consistent"))
        .status,
    ).toBe("valid");
  });

  it("gives a source_failed report and its conflict-labelled twin the same source-failure reason codes", async () => {
    const current = buildAndValidate(
      "authorized_dataset_triangulation",
      await runDataset(mismatch),
    );
    const legacy = relabel(current, "conflict");
    const policy = {
      schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
      subject: current.core.intent.subject,
      report_kind: "authorized_dataset_triangulation" as const,
      required_checks: ["dataset.bundle_consistency"],
    } satisfies VerificationPolicyV1;
    const a = assessPortableVerificationPolicyV1(current, policy);
    const b = assessPortableVerificationPolicyV1(legacy, policy);
    expect(a.decision).toBe("deny");
    expect(a.requirements).toEqual(b.requirements);
    expect(a.reason_codes).toEqual(b.reason_codes);
    // Policy reads the current interpretation, so the earlier conflict label
    // still yields source-failure codes and never a conflict code.
    expect(a.reason_codes).toEqual(
      expect.arrayContaining([
        "POLICY_AUTHORIZED_EVIDENCE_SOURCE_FAILED",
        "POLICY_SOURCE_VERIFICATION_FAILED",
      ]),
    );
    expect(a.reason_codes.some((code) => code.includes("CONFLICT"))).toBe(
      false,
    );
  });
});

type SavedInvalidReport = Readonly<{
  consistency: string;
  current: string;
  legacy_rule_applied: boolean;
  policy_reason_code: string;
  decision: string;
}>;
type InvalidCell = Readonly<{
  kind:
    | "public_triangulation"
    | "authorized_dataset_triangulation"
    | "authorized_ingest_triangulation";
  resolution: string;
  response: "malformed" | "contradicting";
  source: "pass" | "mismatch";
  status: "unavailable" | "invalid";
  reason_code: string;
  consistency: string;
  policy_reason_code: string;
  decision: string;
  saved_invalid_reports: readonly SavedInvalidReport[];
}>;

const invalidCells = matrix.invalid_resolution_cells as InvalidCell[];
const PUBLIC_SUBJECT = Object.freeze({
  kind: "dataset" as const,
  id: "research.dataset.v1",
  hedera_network: NETWORK,
});

function publicEvidence(
  cell: Pick<InvalidCell, "resolution" | "status" | "reason_code">,
): ExplorerPublishedEvidenceV1 {
  const record =
    cell.resolution === "public_record"
      ? {
          status: cell.status,
          reason_code: cell.reason_code,
          observation: null,
          publication: null,
        }
      : {
          status: "resolved" as const,
          reason_code: null,
          observation: {
            id: "dataset.public_record",
            subject: PUBLIC_SUBJECT,
            source: "public_record" as const,
            facts: [available("dataset_fingerprint", FINGERPRINT)],
          },
          publication: {
            hedera_network: NETWORK,
            entity_kind: "dataset_version" as const,
            entity_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            transaction_id: "0.0.123@1793836800.000000001",
            message_id: "7@0.0.12345",
            topic_id: "0.0.12345",
            sequence_number: 7,
          },
        };
  const disclosure =
    cell.resolution === "publication_disclosure"
      ? {
          status: cell.status,
          reason_code: cell.reason_code,
          receipt_observation: null,
          message_binding_observation: null,
        }
      : {
          status: "resolved" as const,
          reason_code: null,
          receipt_observation: {
            id: "dataset.publication_receipt",
            subject: PUBLIC_SUBJECT,
            source: "public_record" as const,
            facts: [
              available("publication.proof.dataset_key", PUBLIC_SUBJECT.id),
              available("publication.proof.fingerprint", FINGERPRINT),
            ],
          },
          message_binding_observation: {
            id: "dataset.core_binding",
            subject: PUBLIC_SUBJECT,
            source: "public_record" as const,
            facts: [
              available("publication.message_sha3_512", DIGEST),
              available("publication.message_bytes", 256),
            ],
          },
        };
  return { public_record: record, disclosure } as ExplorerPublishedEvidenceV1;
}

async function runPublicInvalid(cell: InvalidCell) {
  vi.mocked(verifyDatasetV1WithIntent).mockResolvedValue(
    datasetSource(cell.source),
  );
  vi.mocked(resolveExplorerDatasetPublicationV1).mockResolvedValue(
    publicEvidence(cell),
  );
  vi.mocked(resolveHederaPublicationV1).mockResolvedValue(
    cell.resolution === "hedera_mirror"
      ? {
          status: cell.status,
          reason_code: cell.reason_code,
          observation: null,
        }
      : {
          status: "resolved",
          reason_code: null,
          observation: message("dataset", "hedera_mirror", DIGEST),
        },
  );
  return triangulateDatasetV1(
    { explorer: { base_url: "https://explorer.example.test" } },
    {
      bundle: {},
      files: [],
      intent: { subject: PUBLIC_SUBJECT, expected: [] },
    } as never,
  );
}

const coreFailure =
  (cell: InvalidCell): ResolutionOverride =>
  (base) =>
    ({
      ...base,
      core: {
        status: cell.status,
        reason_code: cell.reason_code,
        evidence: null,
      },
      authorized_observation: null,
      mirror: null,
      mirror_resolution: "not_resolved",
    }) as AuthorizedHcsObservationsV1Result;
const mirrorFailure =
  (cell: InvalidCell): ResolutionOverride =>
  (base) =>
    ({
      ...base,
      mirror: {
        status: cell.status,
        reason_code: cell.reason_code,
        observation: null,
      },
      mirror_resolution: cell.status,
    }) as AuthorizedHcsObservationsV1Result;

/** A report saved by an earlier release: the resolution recorded as invalid, with the given aggregate. */
function savedInvalid(
  report: PortableVerificationReportV1,
  resolution: string,
  consistency: string,
) {
  const context = report.context as Record<string, any>;
  const { report_sha3_512: _digest, ...base } = {
    ...report,
    context: {
      ...context,
      consistency,
      resolution: { ...context.resolution, [resolution]: "invalid" },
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

async function runInvalid(cell: InvalidCell) {
  if (cell.kind === "public_triangulation") return runPublicInvalid(cell);
  const override =
    cell.resolution === "authorized_core"
      ? coreFailure(cell)
      : mirrorFailure(cell);
  if (cell.kind === "authorized_dataset_triangulation") {
    return runDatasetWith(cell.source, override);
  }
  return runIngest(
    {
      source: cell.source,
      registry: "consistent",
      observation: "corroborated",
      consistency: "",
    },
    override,
  );
}

function invalidPolicy(
  report: PortableVerificationReportV1,
  kind: InvalidCell["kind"],
): VerificationPolicyV1 {
  return {
    schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
    subject: report.core.intent.subject as VerificationPolicyV1["subject"],
    report_kind: kind,
    required_checks: ["intent.subject"],
  };
}

describe("an earlier invalid resolution: contradicting evidence is conflict, malformed evidence never is", () => {
  it("covers every resolution x response x source cell once", () => {
    expect(invalidCells).toHaveLength(18);
    expect(
      new Set(
        invalidCells.map(
          (c) => `${c.kind}/${c.resolution}/${c.response}/${c.source}`,
        ),
      ).size,
    ).toBe(18);
  });

  it.each(
    invalidCells.map(
      (cell) =>
        [
          `${cell.kind} ${cell.resolution} ${cell.response} source=${cell.source}`,
          cell,
        ] as const,
    ),
  )("%s", async (_name, cell) => {
    const out = await runInvalid(cell);
    expect(out.consistency).toBe(cell.consistency);
    expect((out.resolution as Record<string, unknown>)[cell.resolution]).toBe(
      cell.status,
    );
    const prefix =
      cell.kind === "authorized_ingest_triangulation" ? "ingest" : "dataset";
    expect(failedSourceChecks(out.report)).toEqual(
      cell.source === "mismatch" ? [`${prefix}.source_binding`] : [],
    );
    const report = createPortableVerificationReportV1({
      kind: cell.kind,
      result: out,
    } as never);
    expect(validatePortableVerificationReportV1(report)).toMatchObject({
      status: "valid",
      aggregate_interpretation: {
        recorded: cell.consistency,
        current: cell.consistency,
        legacy_rule_applied: false,
      },
    });
    const decision = assessPortableVerificationPolicyV1(
      report,
      invalidPolicy(report, cell.kind),
    );
    expect(decision.decision).toBe(cell.decision);
    expect(decision.reason_codes).toContain(cell.policy_reason_code);
    expect(
      decision.reason_codes.some((code) => code.endsWith("_CONFLICT")),
    ).toBe(cell.consistency === "conflict");
    expect(
      decision.reason_codes.includes("POLICY_SOURCE_VERIFICATION_FAILED"),
    ).toBe(cell.source === "mismatch");
    // The authorized builders accept only the aggregate the current rule derives. (The
    // public builder still accepts a caller-stated conflict, which fails closed.)
    if (
      cell.consistency !== "conflict" &&
      cell.kind !== "public_triangulation"
    ) {
      expect(() =>
        createPortableVerificationReportV1({
          kind: cell.kind,
          result: { ...out, consistency: "conflict" },
        } as never),
      ).toThrow(/Inconsistent .* aggregate/);
    }

    // Reports saved with the resolution recorded as invalid stay valid.
    for (const saved of cell.saved_invalid_reports) {
      const earlier = savedInvalid(report, cell.resolution, saved.consistency);
      expect(validatePortableVerificationReportV1(earlier)).toMatchObject({
        status: "valid",
        aggregate_interpretation: {
          recorded: saved.consistency,
          current: saved.current,
          legacy_rule_applied: saved.legacy_rule_applied,
        },
      });
      const earlierDecision = assessPortableVerificationPolicyV1(
        earlier,
        invalidPolicy(report, cell.kind),
      );
      expect(earlierDecision.decision).toBe(saved.decision);
      expect(earlierDecision.reason_codes).toContain(saved.policy_reason_code);
    }
  });
});

type MirrorResponseCell = Readonly<{
  kind:
    | "public_triangulation"
    | "authorized_dataset_triangulation"
    | "authorized_ingest_triangulation"
    | "execution_triangulation";
  response: string;
  source: Source;
  mirror_status: string;
  mirror_reason_code: string | null;
  consistency: string;
  contradiction: boolean;
}>;

const responseCells = (
  matrix.mirror_response_cells as MirrorResponseCell[]
).filter((cell) => cell.kind !== "execution_triangulation");
const MIRROR_TOPIC = "0.0.12345";
const MIRROR_TX = "0.0.123@1793836800.000000001";
const MIRROR_CONSENSUS = "1793836800.000000001";
const CONFLICT_CODES = [
  "POLICY_PUBLIC_EVIDENCE_CONFLICT",
  "POLICY_AUTHORIZED_EVIDENCE_CONFLICT",
  "POLICY_VERIFICATION_CONFLICT",
];

/** A configured Mirror whose topic message or transaction response is the named one. */
function mirrorConfig(response: string) {
  const row = (override: Record<string, unknown> = {}) =>
    Response.json({
      topic_id: MIRROR_TOPIC,
      sequence_number: 7,
      consensus_timestamp: MIRROR_CONSENSUS,
      message: Buffer.from("well-formed message bytes").toString("base64"),
      ...override,
    });
  const fetch_impl = vi.fn(async (raw: string | URL | Request) => {
    const url = new URL(String(raw));
    if (url.pathname.endsWith(`/topics/${MIRROR_TOPIC}/messages/7`)) {
      if (response === "unparseable")
        return new Response("not json", { status: 200 });
      if (response === "empty") return Response.json({});
      if (response === "http_error")
        return new Response("error", { status: 500 });
      if (response === "schema_invalid") return row({ message: "%%%%" });
      if (response === "scope_mismatch") return row({ topic_id: "0.0.999" });
      return row();
    }
    if (url.pathname.endsWith("/transactions/0.0.123-1793836800-000000001")) {
      return Response.json({
        transactions: [
          {
            transaction_id: "0.0.123-1793836800-000000001",
            result:
              response === "transaction_failed"
                ? "INVALID_SIGNATURE"
                : "SUCCESS",
            consensus_timestamp: MIRROR_CONSENSUS,
          },
        ],
      });
    }
    throw new Error(`Unexpected URL: ${url}`);
  });
  return {
    base_urls: { testnet: "https://mirror.example.test/api/v1" },
    fetch_impl: fetch_impl as typeof fetch,
  };
}

async function runResponse(cell: MirrorResponseCell) {
  const config = mirrorConfig(cell.response);
  if (cell.kind === "public_triangulation") {
    vi.mocked(verifyDatasetV1WithIntent).mockResolvedValue(
      datasetSource(cell.source),
    );
    vi.mocked(resolveExplorerDatasetPublicationV1).mockResolvedValue(
      publicEvidence({
        resolution: "none",
        status: "unavailable",
        reason_code: "",
      }),
    );
    const actual = await vi.importActual<
      typeof import("../../src/resolvers/hederaMirrorV1.js")
    >("../../src/resolvers/hederaMirrorV1.js");
    vi.mocked(resolveHederaPublicationV1).mockImplementation(
      (_config, publication, subject) =>
        actual.resolveHederaPublicationV1(config, publication, subject),
    );
    const out = await triangulateDatasetV1(
      {
        explorer: { base_url: "https://explorer.example.test" },
        mirror: config,
      },
      {
        bundle: {},
        files: [],
        intent: { subject: PUBLIC_SUBJECT, expected: [] },
      } as never,
    );
    return { out, mirror: out.resolution.hedera_mirror };
  }
  const kind =
    cell.kind === "authorized_dataset_triangulation" ? "dataset" : "ingest";
  const mirror = await resolveHederaMessageV1(
    config,
    {
      hedera_network: NETWORK,
      topic_id: MIRROR_TOPIC,
      sequence_number: 7,
      transaction_id: MIRROR_TX,
    },
    {
      kind,
      id: kind === "dataset" ? "research.dataset.v1" : "research.ingest",
      hedera_network: NETWORK,
    },
  );
  expect(mirror).toMatchObject({
    status: cell.mirror_status,
    reason_code: cell.mirror_reason_code,
  });
  const override: ResolutionOverride = (base) =>
    ({
      ...base,
      mirror,
      mirror_resolution: mirror.status,
    }) as AuthorizedHcsObservationsV1Result;
  const out =
    kind === "dataset"
      ? await runDatasetWith(cell.source, override)
      : await runIngest(
          {
            source: cell.source,
            registry: "consistent",
            observation: "corroborated",
            consistency: "",
          },
          override,
        );
  return { out, mirror: mirror.status };
}

describe("Mirror responses: contradicting data is a conflict, a malformed response never is", () => {
  it("covers every kind x response x source cell once", () => {
    const all = matrix.mirror_response_cells as MirrorResponseCell[];
    expect(all).toHaveLength(54);
    expect(
      new Set(all.map((c) => `${c.kind}/${c.response}/${c.source}`)).size,
    ).toBe(54);
    for (const cell of all)
      expect(cell.consistency === "conflict").toBe(cell.contradiction);
  });

  it.each(
    responseCells.map(
      (cell) =>
        [`${cell.kind} ${cell.response} source=${cell.source}`, cell] as const,
    ),
  )(
    "%s",
    async (_name, cell) => {
      const { out, mirror } = await runResponse(cell);
      expect(mirror).toBe(cell.mirror_status);
      expect(out.consistency).toBe(cell.consistency);
      const prefix =
        cell.kind === "authorized_ingest_triangulation" ? "ingest" : "dataset";
      expect(failedSourceChecks(out.report)).toEqual(
        cell.source === "mismatch" ? [`${prefix}.source_binding`] : [],
      );
      const report = createPortableVerificationReportV1({
        kind: cell.kind,
        result: out,
      } as never);
      expect(validatePortableVerificationReportV1(report)).toMatchObject({
        status: "valid",
        aggregate_interpretation: {
          recorded: cell.consistency,
          current: cell.consistency,
          legacy_rule_applied: false,
        },
      });
      const decision = assessPortableVerificationPolicyV1(
        report,
        invalidPolicy(report, cell.kind as never),
      );
      expect(decision.decision).not.toBe("allow");
      const conflicts = decision.reason_codes.filter((code) =>
        CONFLICT_CODES.includes(code),
      );
      expect(conflicts.length > 0).toBe(cell.contradiction);
      // The authorized builders never accept conflict for a malformed response. The
      // public builder still accepts a caller-stated conflict, as earlier releases did.
      if (!cell.contradiction && cell.kind !== "public_triangulation") {
        expect(() =>
          createPortableVerificationReportV1({
            kind: cell.kind,
            result: { ...out, consistency: "conflict" },
          } as never),
        ).toThrow(/Inconsistent .* aggregate/);
      }
    },
    15_000,
  );
});
