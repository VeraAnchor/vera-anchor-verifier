// A malformed sequence number or transaction row in an execution Mirror reply is invalid: never a match,
// never a conflict.
// Offline and synthetic. Case IDs such as F10 are those of the ETA-2A interface comparison.
import { describe, expect, it } from "vitest";
import { VERIFICATION_POLICY_SCHEMA_VERSION } from "../../src/policy/contractV1.js";
import { triangulateExecutionWithPolicyV1 } from "../../src/policy/evaluateV1.js";
import { verifyExecutionV1WithIntent } from "../../src/profiles/execution/verificationV1.js";
import { validatePortableVerificationReportV1 } from "../../src/reports/validationV1.js";
import { resolveExecutionHederaV1 } from "../../src/resolvers/executionMirrorV1.js";
import type { ExecutionHederaTargetV1 } from "../../src/triangulation/executionPlanV1.js";
import { triangulatePublicExecutionV1 } from "../../src/triangulation/executionPublicV1.js";

type Row = Record<string, unknown>;

const NETWORK = "testnet" as const;
const MIRROR = "https://mirror.example.test/api/v1";
const JOB = "11111111-1111-4111-8111-111111111111";
const HASH = "a".repeat(128);
const TOPIC = "0.0.22";
const TX = "0.0.11@1792033594.000000001";
const MAX = Number.MAX_SAFE_INTEGER;
const REFUSED = "MIRROR_RESPONSE_INVALID";
const INVALID = `invalid ${REFUSED} | ${REFUSED} | ${REFUSED}`;

/** Puts a token into the body exactly as written, which JSON.stringify cannot. */
const raw = (token: string) => `@@${token}@@`;
const body = (value: unknown) =>
  JSON.stringify(value).replace(/"@@(.*?)@@"/g, "$1");

function message(over: Row = {}): Row {
  return {
    topic_id: TOPIC,
    sequence_number: 3,
    consensus_timestamp: "1792033600.123456789",
    message: "YWJj",
    ...over,
  };
}

function target(
  sequence_number: number,
  role: ExecutionHederaTargetV1["role"] = "acceptance_anchor",
): ExecutionHederaTargetV1 {
  return {
    network: NETWORK,
    source: "public_record",
    role,
    observation_fact_prefix: `ledger.public_record.${role}`,
    transaction_id: null,
    topic_id: TOPIC,
    sequence_number,
  };
}

/** A transaction row; a member set to undefined is absent from the reply. */
function tx(over: Row = {}): Row {
  return { transaction_id: TX, result: "SUCCESS", ...over };
}

function txTarget(
  role?: ExecutionHederaTargetV1["role"],
): ExecutionHederaTargetV1 {
  return {
    ...target(3, role),
    transaction_id: TX,
    topic_id: null,
    sequence_number: null,
  };
}

/** One raw reply for each target, in order. */
async function resolve(
  replies: readonly string[],
  targets: readonly ExecutionHederaTargetV1[],
) {
  const queue = [...replies];
  return resolveExecutionHederaV1(
    {
      base_urls: { testnet: MIRROR },
      fetch_impl: (async () => new Response(queue.shift())) as typeof fetch,
    },
    {
      subject: { kind: "execution", id: JOB, hedera_network: NETWORK },
      targets,
    },
  );
}

/** Status, reason, then each fact: a value in quotes, or the reason it is unavailable. */
async function observe(
  reply: string,
  sequence = 3,
  scope = target(sequence),
): Promise<string> {
  const out = await resolve([reply], [scope]);
  const facts = out.observation.facts.map((fact) =>
    fact.state === "available" ? JSON.stringify(fact.value) : fact.reason_code,
  );
  return `${out.status} ${out.reason_code} | ${facts.join(" | ")}`;
}

const resolved = (sequence: number) =>
  `resolved null | "${TOPIC}" | "${sequence}"`;

describe("Execution Mirror sequence numbers are validated as written", () => {
  it.each<[string, unknown, number]>([
    ["F00", 3, 3],
    ["canonical text", "3", 3],
    ["zero fraction", raw("3.000"), 3],
    ["exponent", raw("3e0"), 3],
    ["exponent, capital and plus", raw("0.3E+1"), 3],
    ["negative exponent", raw("300e-2"), 3],
    ["exponent, leading zeros", raw("4.0256e0000000004"), 40256],
    ["trailing zeros in the integer", raw("100"), 100],
    ["largest safe integer", raw(String(MAX)), MAX],
    ["largest safe integer as text", String(MAX), MAX],
    ["largest safe integer with an exponent", raw("9.007199254740991e15"), MAX],
  ])("accepts an exact integer: %s", async (_id, sequence_number, expected) => {
    expect(await observe(body(message({ sequence_number })), expected)).toBe(
      resolved(expected),
    );
  });

  it.each<[string, unknown, number]>([
    ["F01", raw("3.5"), 3],
    ["F10", raw("3.0000000000000001"), 3],
    ["F11", "0x3", 3],
    ["F12", [3], 3],
    ["F13", true, 1],
    ["fraction just below", raw("2.99999999999999999999"), 3],
    ["rounded fraction with an exponent", raw("0.30000000000000000001e1"), 3],
    ["list of text", ["3"], 3],
    ["text with spaces", " 3 ", 3],
    ["text with a sign", "+3", 3],
    ["text with a leading zero", "03", 3],
    ["text with a zero fraction", "3.0", 3],
    ["text with an exponent", "3e0", 3],
    ["text with a rounded fraction", "3.0000000000000001", 3],
    ["empty text", "", 3],
    ["false", false, 3],
    ["null", null, 3],
    ["absent", undefined, 3],
    ["object", {}, 3],
    ["zero", 0, 3],
    ["negative", -3, 3],
    ["unsafe integer", raw("9007199254740992"), MAX],
    ["unsafe integer as text", "9007199254740993", MAX],
    ["fraction that rounds to the safe bound", raw(`${MAX}.1`), MAX],
    ["unbounded exponent", raw("1e999999999999999999999"), 3],
    ["unbounded negative exponent", raw("1e-999999999999999999999"), 3],
  ])("refuses %s", async (_id, sequence_number, expected) => {
    expect(await observe(body(message({ sequence_number })), expected)).toBe(
      INVALID,
    );
  });

  it.each<[string, Row]>([
    ["rounded fraction", { sequence_number: raw("4.0000000000000001") }],
    ["hexadecimal text", { sequence_number: "0x4" }],
    ["list", { sequence_number: [4] }],
    ["true", { sequence_number: true }],
    [
      "rounded fraction in another topic",
      { sequence_number: raw("3.0000000000000001"), topic_id: "0.0.999" },
    ],
  ])(
    "does not call a malformed other message a conflict: %s",
    async (_id, over) => {
      expect(await observe(body(message(over)))).toBe(INVALID);
    },
  );

  it.each<[string, Row, string, string]>([
    ["number", { sequence_number: 4 }, TOPIC, "4"],
    ["text", { sequence_number: "4" }, TOPIC, "4"],
    ["exponent", { sequence_number: raw("4e0") }, TOPIC, "4"],
    ["topic", { topic_id: "0.0.999" }, "0.0.999", "3"],
  ])(
    "still calls a well-formed other message a conflict: %s",
    async (_id, over, topic, sequence) => {
      expect(await observe(body(message(over)))).toBe(
        `conflict MIRROR_MESSAGE_SCOPE_MISMATCH | "${topic}" | "${sequence}"`,
      );
    },
  );

  it("judges only the message's own sequence number", async () => {
    const other = {
      sequence_number: raw("3.0000000000000001"),
      running_hash_version: raw("3.5"),
    };
    expect(await observe(body(message({ chunk_info: other, fee: -1 })))).toBe(
      resolved(3),
    );
  });

  it("reads escaped member names and number-like text correctly", async () => {
    const escaped = (token: string) =>
      body(message({ memo: '"sequence_number":3.5,' })).replace(
        '"sequence_number":3,',
        `"sequence\\u005fnumber": ${token} ,`,
      );
    expect(await observe(escaped("3"))).toBe(resolved(3));
    expect(await observe(escaped("3.0000000000000001"))).toBe(INVALID);
  });

  it("handles a number as long as the response allows", async () => {
    const zeros = "0".repeat(250_000);
    const reply = (token: string) =>
      body(message({ sequence_number: raw(token) }));
    expect(await observe(reply(`3.${zeros}`))).toBe(resolved(3));
    expect(await observe(reply(`3.${zeros}1`))).toBe(INVALID);
  }, 5_000);

  it("still reads a deeply nested reply and refuses text that is not JSON", async () => {
    const depth = 50_000;
    const nested = `${"[".repeat(depth)}3.0000000000000001${"]".repeat(depth)}`;
    expect(await observe(body(message({ extra: raw(nested) })))).toBe(
      resolved(3),
    );
    for (const token of ["03", "3.", ".3e1", "+3", "0x3", "NaN"])
      expect(
        await observe(body(message({ sequence_number: raw(token) }))),
      ).toBe(
        "invalid MIRROR_MESSAGE_INVALID | MIRROR_MESSAGE_INVALID | MIRROR_MESSAGE_INVALID",
      );
  });

  it("keeps a conflict of one target beside a malformed reply for another", async () => {
    const wrong = body(message({ sequence_number: 4 }));
    const malformed = body(message({ sequence_number: [3] }));
    const targets = [target(3), target(3, "result_evidence_anchor")];
    for (const replies of [
      [wrong, malformed],
      [malformed, wrong],
    ]) {
      const out = await resolve(replies, targets);
      expect([out.status, out.reason_code]).toEqual([
        "conflict",
        "MIRROR_MESSAGE_SCOPE_MISMATCH",
      ]);
    }
  });

  it("does not let a sound reply for one target hide a malformed reply for another", async () => {
    const sound = body(message());
    const malformed = body(message({ sequence_number: [3] }));
    const targets = [target(3), target(3, "result_evidence_anchor")];
    for (const replies of [
      [sound, malformed],
      [malformed, sound],
    ]) {
      const out = await resolve(replies, targets);
      expect([out.status, out.reason_code]).toEqual(["invalid", REFUSED]);
    }
  });
});

const failed = { result: "INVALID_SIGNATURE" };
const list = { transaction_id: [TX] };
const rounded = { transaction_id: raw("3.0000000000000001") };
const other = { transaction_id: "0.0.78@1792033594.000000001" };

describe("Execution Mirror transaction rows are validated before they are matched", () => {
  const CONFIRMED = `resolved null | "${TX}"`;
  const CONFLICT =
    "conflict MIRROR_TRANSACTION_CONFLICT | MIRROR_TRANSACTION_CONFLICT";
  const MALFORMED = `invalid ${REFUSED} | ${REFUSED}`;

  /** Every case must read the same in both row orders. */
  async function both(rows: readonly unknown[]): Promise<string> {
    const read = (transactions: readonly unknown[]) =>
      observe(body({ transactions }), 3, txTarget());
    const forward = await read(rows);
    expect(await read([...rows].reverse())).toBe(forward);
    return forward;
  }

  it.each<[string, unknown[]]>([
    ["alone", [tx()]],
    [
      "in the hyphenated form",
      [tx({ transaction_id: "0.0.11-1792033594-000000001" })],
    ],
    [
      "with unpadded nanoseconds",
      [tx({ transaction_id: "0.0.11@1792033594.1" })],
    ],
    ["beside another transaction", [tx(), tx(other)]],
    ["beside another failed transaction", [tx(), tx({ ...other, ...failed })]],
    ["beside another transaction without a result", [tx(), other]],
    ["beside a row with a null ID", [tx(), tx({ transaction_id: null })]],
    ["beside a row without an ID", [tx(), tx({ transaction_id: undefined })]],
    [
      "beside a row with other text as its ID",
      [tx(), tx({ transaction_id: "x" })],
    ],
    ["beside entries that are not rows", [null, tx(), "row"]],
    ["as the last of 32 rows", [...Array(31).fill(tx(other)), tx()]],
  ])("confirms a success %s", async (_id, rows) => {
    expect(await both(rows)).toBe(CONFIRMED);
  });

  it.each<[string, unknown[]]>([
    ["a failure", [tx(failed)]],
    ["a failure beside another transaction", [tx(failed), tx(other)]],
    ["a success and a failure", [tx(), tx(failed)]],
    ["two successes", [tx(), tx()]],
  ])("still calls well-formed rows a conflict: %s", async (_id, rows) => {
    expect(await both(rows)).toBe(CONFLICT);
  });

  it.each<[string, unknown[]]>([
    ["a success with a list ID", [tx(list)]],
    ["a failure with a list ID", [tx({ ...list, ...failed })]],
    [
      "a success, then a failure with a list ID",
      [tx(), tx({ ...list, ...failed })],
    ],
    ["a failure, then a success with a list ID", [tx(failed), tx(list)]],
    [
      "a success, then an object ID",
      [tx(), tx({ transaction_id: { id: TX } })],
    ],
    ["a success, then a number ID", [tx(), tx({ transaction_id: 11 })]],
    ["a success, then a true ID", [tx(), tx({ transaction_id: true })]],
    ["another transaction, then a list ID", [tx(other), tx(list)]],
    ["a list ID between two sound rows", [tx(), tx(list), tx(other)]],
    ["no result", [tx({ result: undefined })]],
    ["a null result", [tx({ result: null })]],
    ["a list result", [tx({ result: ["SUCCESS"] })]],
    ["a true result", [tx({ result: true })]],
    ["an empty result", [tx({ result: "" })]],
    ["a result with spaces", [tx({ result: " SUCCESS " })]],
    [
      "a success, then the same transaction without a result",
      [tx(), { transaction_id: TX }],
    ],
    ["no rows", []],
    ["only another transaction", [tx(other)]],
    ["only a row without an ID", [tx({ transaction_id: null })]],
    ["only other text as the ID", [tx({ transaction_id: "x" })]],
    ["only entries that are not rows", [null, "row"]],
    ["more than 32 rows", [...Array(32).fill(tx(other)), tx()]],
  ])("refuses %s", async (_id, rows) => {
    expect(await both(rows)).toBe(MALFORMED);
  });

  // JSON.parse rounds some of these to an integer; none may read as a missing ID.
  it.each([
    "3",
    "0",
    "-3",
    "3.0",
    "3e0",
    "3.5",
    "3.0000000000000001",
    "-3.0000000000000001",
    "2.99999999999999999999",
    "0.30000000000000000001e1",
    `${MAX}.1`,
    "9007199254740993",
    "1e-400",
    "-1e-400",
    "-0.0",
    "1e400",
  ])("refuses a number as an ID: %s", async (token) => {
    const id = { transaction_id: raw(token) };
    for (const rows of [
      [tx(), tx({ ...id, ...failed })],
      [tx(), tx(id)],
      [tx(failed), tx(id)],
      [tx(), tx(id), tx({ transaction_id: null })],
      [tx(id)],
    ])
      expect(await both(rows)).toBe(MALFORMED);
  });

  it("judges only the ID and the result of a row", async () => {
    const fee = { charged_tx_fee: raw("3.0000000000000001") };
    for (const id of [null, undefined, other.transaction_id])
      expect(
        await both([tx(fee), tx({ ...fee, ...failed, transaction_id: id })]),
      ).toBe(CONFIRMED);
    expect(await both([tx(), raw("3.0000000000000001")])).toBe(CONFIRMED);
    expect(await both([tx({ result: raw("3.0000000000000001") })])).toBe(
      MALFORMED,
    );
  });

  it("refuses a reply whose transactions are not a list", async () => {
    for (const reply of [{}, { transactions: null }, { transactions: tx() }])
      expect(await observe(body(reply), 3, txTarget())).toBe(MALFORMED);
  });

  it("ranks a conflict over a malformed reply, and that over a sound one", async () => {
    const targets = [txTarget(), txTarget("result_evidence_anchor")];
    const reply = (over: Row) => body({ transactions: [tx(over)] });
    for (const [first, second, expected] of [
      [failed, list, "conflict MIRROR_TRANSACTION_CONFLICT"],
      [{}, list, `invalid ${REFUSED}`],
    ] as const)
      for (const replies of [
        [reply(first), reply(second)],
        [reply(second), reply(first)],
      ]) {
        const out = await resolve(replies, targets);
        expect(`${out.status} ${out.reason_code}`).toBe(expected);
      }
  });
});

describe("Execution triangulation of malformed Mirror evidence", () => {
  const evidence = (sequence_number: number) => ({
    available: true,
    contract_version: "1.0.0",
    execution: {
      job_id: JOB,
      program: "sage",
      proof_date: "2026-10-15",
      hedera_network: NETWORK,
      pipeline_hash: HASH,
    },
    acceptance: {
      digest: HASH,
      hcs: {
        transaction_id: TX,
        topic_id: TOPIC,
        sequence_number,
        message_id: `${sequence_number}@${TOPIC}`,
        data_hash_sha3_512: HASH,
      },
    },
  });

  function setup(
    sequence_number: unknown,
    claimed: number,
    transactions: readonly unknown[],
  ) {
    const fetch_impl = (async (input: string | URL) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith(`/sage/jobs/${JOB}/standards`))
        return new Response(body(evidence(claimed)), {
          headers: { "Content-Type": "application/json" },
        });
      if (url.pathname.includes("/transactions/"))
        return new Response(body({ transactions }));
      if (url.pathname.endsWith(`/topics/${TOPIC}/messages/${claimed}`))
        return new Response(body(message({ sequence_number })));
      throw new Error(`Unexpected read: ${url}`);
    }) as typeof fetch;
    const input = {
      evidence: evidence(claimed),
      intent: {
        subject: {
          kind: "execution" as const,
          id: JOB,
          hedera_network: NETWORK,
        },
        expected: [],
      },
    };
    const config = {
      explorer: { base_url: "https://explorer.example.test", fetch_impl },
      mirror: { base_urls: { testnet: MIRROR }, fetch_impl },
    };
    return { config, input };
  }

  async function triangulate(
    sequence_number: unknown,
    claimed = 3,
    transactions: readonly unknown[] = [tx()],
    member: "sequence_number" | "transaction_id" = "sequence_number",
  ) {
    const { config, input } = setup(sequence_number, claimed, transactions);
    const out = await triangulatePublicExecutionV1(config, input);
    const outcome = (id: string) => {
      const relationship = out.comparison?.relationships.find(
        (entry) => entry.id === id,
      );
      const fact = relationship?.fact_comparisons.find(
        (entry) => entry.key === `acceptance_anchor.${member}`,
      );
      return `${relationship?.status}, ${member.split("_")[0]} ${fact?.outcome}`;
    };
    // Both sides claim the same message here, so both compare alike with Mirror.
    expect(outcome("provided_hedera")).toBe(outcome("public_record_hedera"));
    return `${out.status} ${out.reason_code}: ${outcome("public_record_hedera")}`;
  }

  async function evaluate(
    sequence_number: unknown,
    claimed: number,
    transactions: readonly unknown[],
  ) {
    const { config, input } = setup(sequence_number, claimed, transactions);
    const verified = verifyExecutionV1WithIntent(input);
    const out = await triangulateExecutionWithPolicyV1(config, input, {
      schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
      subject: verified.intent.subject,
      report_kind: "execution_triangulation",
      required_checks: ["intent.subject"],
      required_assurance: ["mirror_corroboration"],
      execution_scope: verified.verification_scope,
    });
    expect(validatePortableVerificationReportV1(out.report).status).toBe(
      "valid",
    );
    const of = (key: string) =>
      out.policy.requirements.find((entry) => entry.key === key);
    const assurance = of("assurance.mirror_corroboration")?.outcome;
    const failed = of("verification.public_evidence")?.outcome === "fail";
    return {
      decision: out.policy.decision,
      outcome: `corroboration ${assurance}, evidence ${failed ? "contradicted" : "not contradicted"}`,
    };
  }

  async function decide(sequence_number: unknown, claimed = 3) {
    return (await evaluate(sequence_number, claimed, [tx()])).outcome;
  }

  // An execution report never emits the source checks that a consistent aggregate needs, so its
  // sound evidence ends in review, not allow.
  it.each<[string, unknown[], string, string, string]>([
    [
      "a success beside another transaction",
      [tx(), tx(other)],
      "resolved null: consistent, transaction pass",
      "review",
      "corroboration pass, evidence not contradicted",
    ],
    [
      "a failure",
      [tx(failed)],
      "conflict MIRROR_TRANSACTION_CONFLICT: incomplete, transaction indeterminate",
      "deny",
      "corroboration unresolved, evidence contradicted",
    ],
    ...(
      [
        [
          "a success, then a failure with a list ID",
          [tx(), tx({ ...list, ...failed })],
        ],
        [
          "a failure with a list ID, then a success",
          [tx({ ...list, ...failed }), tx()],
        ],
        [
          "a success, then a failure with a rounded number ID",
          [tx(), tx({ ...rounded, ...failed })],
        ],
        [
          "a failure with a rounded number ID, then a success",
          [tx({ ...rounded, ...failed }), tx()],
        ],
        ["a success with a list ID", [tx(list)]],
        ["a success without a result", [tx({ result: undefined })]],
        ["no rows", []],
      ] as [string, unknown[]][]
    ).map(([id, rows]): [string, unknown[], string, string, string] => [
      id,
      rows,
      `invalid ${REFUSED}: incomplete, transaction indeterminate`,
      "review",
      "corroboration unresolved, evidence not contradicted",
    ]),
  ])(
    "carries transaction rows through to policy: %s",
    async (_id, rows, triangulated, decision, outcome) => {
      expect({
        triangulated: await triangulate(3, 3, rows, "transaction_id"),
        ...(await evaluate(3, 3, rows)),
      }).toEqual({ triangulated, decision, outcome });
    },
    15_000,
  );

  it.each<[string, unknown]>([
    ["number", 3],
    ["canonical text", "3"],
    ["exponent", raw("3e0")],
  ])(
    "matches a well-formed sequence number: %s",
    async (_id, sequence) => {
      expect(await triangulate(sequence)).toBe(
        "resolved null: consistent, sequence pass",
      );
      expect(await decide(sequence)).toBe(
        "corroboration pass, evidence not contradicted",
      );
    },
    15_000,
  );

  it("contradicts a well-formed sequence number of another message", async () => {
    expect(await triangulate(4)).toBe(
      "conflict MIRROR_MESSAGE_SCOPE_MISMATCH: conflict, sequence fail",
    );
    expect(await decide(4)).toBe(
      "corroboration unresolved, evidence contradicted",
    );
  }, 15_000);

  it.each<[string, unknown, number]>([
    ["F10", raw("3.0000000000000001"), 3],
    ["F11", "0x3", 3],
    ["F12", [3], 3],
    ["F13", true, 1],
    ["text with a leading zero", "03", 3],
    ["rounded fraction naming another message", raw("4.0000000000000001"), 3],
  ])(
    "neither matches nor contradicts: %s",
    async (_id, sequence, claimed) => {
      expect(await triangulate(sequence, claimed)).toBe(
        `invalid ${REFUSED}: incomplete, sequence indeterminate`,
      );
      expect(await decide(sequence, claimed)).toBe(
        "corroboration unresolved, evidence not contradicted",
      );
    },
    15_000,
  );
});
