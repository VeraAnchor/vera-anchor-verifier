// Malformed or self-contradicting Mirror replies are unavailable, never resolved or a conflict.
// Offline and synthetic. Case IDs such as A10 are those of the ETA-2A interface comparison.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { sha3_512Hex } from "../../src/crypto/sha3.js";
import { VERIFICATION_POLICY_SCHEMA_VERSION } from "../../src/policy/contractV1.js";
import { triangulateDatasetWithPolicyV1 } from "../../src/policy/evaluateV1.js";
import { resolveHederaPublicationV1 } from "../../src/resolvers/hederaMirrorV1.js";

type Row = Record<string, unknown>;

const NETWORK = "testnet" as const;
const MIRROR = "https://mirror.example.test/api/v1";
const INVALID = "unavailable MIRROR_RESPONSE_INVALID";
const SCOPE = "conflict MIRROR_MESSAGE_SCOPE_MISMATCH";
const MISSING = "unavailable MIRROR_MESSAGE_REASSEMBLY_UNAVAILABLE";
const FAILED = "conflict MIRROR_TRANSACTION_FAILED";

/** Puts a token into the body exactly as written, which JSON.stringify cannot. */
const raw = (token: string) => `@@${token}@@`;
const body = (value: unknown) =>
  JSON.stringify(value).replace(/"@@(.*?)@@"/g, "$1");
const b64 = (text: string) => Buffer.from(text).toString("base64");

const TOPIC = "0.0.8751296";
const SEQ = 40256;
const TX = "0.0.77@1700000000.000000001";
const TX_PATH = "0.0.77-1700000000-000000001";

function row(over: Row = {}): Row {
  return {
    topic_id: TOPIC,
    sequence_number: SEQ,
    consensus_timestamp: "1700000002.000000000",
    message: b64("abc"),
    chunk_info: null,
    ...over,
  };
}

type Reply = {
  message: unknown;
  before?: unknown[];
  after?: unknown[];
  transactions?: unknown[];
};

const LABELS = new Map(
  ["abc", "abX"].map((text) => [sha3_512Hex(Buffer.from(text)), text]),
);

/** `message` may be a complete raw body. Anything not supplied is a failed read. */
async function observe(reply: Reply): Promise<string> {
  const respond = (url: URL): string => {
    if (url.pathname.endsWith(`/messages/${SEQ}`))
      return typeof reply.message === "string"
        ? reply.message
        : body(reply.message);
    if (url.pathname.endsWith(`/transactions/${TX_PATH}`))
      return body({ transactions: reply.transactions });
    const rows =
      url.searchParams.get("order") === "desc" ? reply.before : reply.after;
    if (!rows) throw new Error(`Unexpected read: ${url}`);
    return body({ messages: rows });
  };
  const out = await resolveHederaPublicationV1(
    {
      base_urls: { testnet: MIRROR },
      fetch_impl: (async (url: string) =>
        new Response(respond(new URL(url)))) as typeof fetch,
    },
    {
      hedera_network: NETWORK,
      entity_kind: "dataset_version",
      entity_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      transaction_id: reply.transactions ? TX : null,
      message_id: `${SEQ}@${TOPIC}`,
      topic_id: TOPIC,
      sequence_number: SEQ,
    },
    { kind: "dataset", id: "demo", hedera_network: NETWORK },
  );
  if (out.status !== "resolved") {
    expect(out.observation).toBeNull();
    return `${out.status} ${out.reason_code}`;
  }
  const digest = out.observation?.facts.find(
    (fact) => fact.key === "publication.message_sha3_512",
  );
  return `resolved ${LABELS.get(String(digest && "value" in digest ? digest.value : "")) ?? "other"}`;
}

describe("Mirror numbers are validated as written", () => {
  it.each([
    ["A00", SEQ],
    ["A01", "40256"],
    ["A02", raw("4.0256e4")],
    ["exponent, capital and plus", raw("4.0256E+4")],
    ["exponent, leading zeros", raw("4.0256e0000000004")],
    ["negative exponent", raw("402560e-1")],
    ["zero fraction", raw("40256.000")],
  ])("accepts an exact integer: %s", async (_id, sequence_number) => {
    expect(await observe({ message: row({ sequence_number }) })).toBe(
      "resolved abc",
    );
  });

  it.each([
    ["A03", raw("40256.5")],
    ["A04", true],
    ["A10", raw("40256.000000000001")],
    ["A11", "40256.000000000001"],
    ["A12", raw("1.00000000000000001")],
    ["A20", "0x9D40"],
    ["A21", " 40256 "],
    ["A22", "+040256"],
    ["A23", "0x1"],
    ["rounded fraction with an exponent", raw("4.02560000000000000001e4")],
    ["text with an exponent", "4.0256e4"],
    ["text with a zero fraction", "40256.0"],
    ["text with a leading zero", "040256"],
    ["empty text", ""],
    ["zero", 0],
    ["negative", -40256],
    ["unsafe integer", raw("9007199254740992")],
    ["unsafe integer that rounds", raw("9007199254740993")],
    ["unsafe integer as text", "9007199254740993"],
    ["unbounded exponent", raw("1e999999999999999999999")],
    ["unbounded negative exponent", raw("1e-999999999999999999999")],
    ["list", [SEQ]],
    ["object", {}],
    ["null", null],
  ])("refuses anything else: %s", async (_id, sequence_number) => {
    expect(await observe({ message: row({ sequence_number }) })).toBe(INVALID);
  });

  it("A05: a well-formed other message is still a conflict", async () => {
    expect(await observe({ message: row({ sequence_number: 7 }) })).toBe(SCOPE);
  });

  it("A13: precision lost before the reply arrives cannot be seen", async () => {
    const reply = body(row({ sequence_number: raw("40256.000000000001") }));
    expect(await observe({ message: reply })).toBe(INVALID);
    expect(await observe({ message: JSON.stringify(JSON.parse(reply)) })).toBe(
      "resolved abc",
    );
  });

  it("leaves text, escapes and members it does not read alone", async () => {
    const message = row({
      note: 'a "40256.5\\" 1.5, \\\\',
      'odd "1.5': raw("0.1"),
      running_hash_version: raw("-3"),
    });
    expect(await observe({ message })).toBe("resolved abc");
  });

  it.each(["040256", "+40256", "40256.", ".5", "4e", "0x9D40", "--1", "1-1"])(
    "does not repair invalid JSON: %s",
    async (token) => {
      const message = body(row({ sequence_number: raw(token) }));
      expect(await observe({ message })).toBe(INVALID);
    },
  );

  it("handles a body of long and numerous numbers in bounded time", async () => {
    const digits = "1".repeat(400_000);
    const message = body(
      row({
        long: raw(`${digits}.${digits}e-${digits}`),
        many: raw(`[${"1.5,".repeat(200_000)}1]`),
      }),
    );
    expect(await observe({ message })).toBe("resolved abc");
  }, 5_000);
});

// The locator names part 2 of 3, so both windows are read and overlap on it.
const GROUP = {
  account_id: "0.0.9",
  nonce: 0,
  scheduled: false,
  transaction_valid_start: "1700000000.000000001",
};
const OTHER = { ...GROUP, account_id: "0.0.10" };
function chunk(number: number, text: string, over: Row = {}): Row {
  return row({
    sequence_number: SEQ - 2 + number,
    consensus_timestamp: `170000000${number}.000000000`,
    message: b64(text),
    chunk_info: { number, total: 3, initial_transaction_id: GROUP },
    ...over,
  });
}
const info = (part: Row, over: Row): Row => ({
  ...part,
  chunk_info: { ...(part.chunk_info as Row), ...over },
});
const [c1, c2, c3] = [chunk(1, "a"), chunk(2, "b"), chunk(3, "c")];
const parts = (
  after: unknown[],
  before: unknown[] = [c2, c1],
  message: Row = c2,
) => observe({ message, before, after });

describe("Mirror chunk numbers are validated as written", () => {
  it.each([
    ["B50", { total: raw("3.0000000000000001") }],
    ["total as hex text", { total: "0x3" }],
    ["total as a list", { total: [3] }],
    ["number with a rounded fraction", { number: raw("2.0000000000000001") }],
    ["number as padded text", { number: "02" }],
    ["number as true", { number: true }],
  ])("refuses %s", async (_id, over) => {
    expect(await parts([c2, c3], undefined, info(c2, over))).toBe(INVALID);
    expect(await parts([info(c2, over), c3])).toBe(INVALID);
  });

  it("accepts exact forms in every copy", async () => {
    const same = info(c2, { number: "2", total: raw("0.3e1") });
    expect(await parts([same, c3], [c2, c1], same)).toBe("resolved abc");
  });

  const nonce = (value: unknown) =>
    info(c3, { initial_transaction_id: { ...GROUP, nonce: value } });

  it.each([
    ["0", 0],
    ["0 as text", "0"],
    ["0.0", raw("0.0")],
    ["0e9", raw("0e9")],
    ["null", null],
    ["absent", undefined],
  ])("treats nonce %s as zero", async (_id, value) => {
    expect(await parts([c2, nonce(value)])).toBe("resolved abc");
  });

  it.each([
    ["B51 false", false],
    ["B52 []", []],
    ["empty text", ""],
    ["space", " "],
    ["00", "00"],
    ["hex text", "0x0"],
    ["signed text", "-0"],
    ["signed zero", raw("-0")],
    ["negative", -1],
    ["a fraction that rounds to zero", raw("1e-400")],
    ["a fraction that rounds to one", raw("1.00000000000000001")],
    ["unsafe", raw("9007199254740993")],
  ])("refuses nonce %s", async (_id, value) => {
    expect(await parts([c2, nonce(value)])).toBe(INVALID);
  });

  it("refuses a malformed nonce beside a direct transaction ID", async () => {
    const direct = (value: unknown) =>
      [c1, c2, c3].map((part) =>
        info(part, {
          initial_transaction_id: { transaction_id: TX, nonce: value },
        }),
      ) as [Row, Row, Row];
    const [a, b, c] = direct(0);
    expect(await parts([b, c], [b, a], b)).toBe("resolved abc");
    const [x, y, z] = direct(false);
    expect(await parts([y, z], [y, x], y)).toBe(INVALID);
  });

  it("B53: another nonce is another group, so the part is missing", async () => {
    expect(await parts([c2, nonce(1)])).toBe(MISSING);
  });

  it("refuses a numeric valid start that only rounding makes whole", async () => {
    const start = (seconds: unknown) =>
      info(c3, {
        initial_transaction_id: {
          ...GROUP,
          transaction_valid_start: { seconds, nanos: 1 },
        },
      });
    expect(await parts([c2, start(1700000000)])).toBe("resolved abc");
    expect(await parts([c2, start(raw("1.7e9"))])).toBe("resolved abc");
    expect(await parts([c2, start(raw("1700000000.00000000001"))])).toBe(
      INVALID,
    );
  });
});

describe("Copies of one Mirror message must agree", () => {
  it.each([
    ["B00: agreeing copies", [c2, c3, c3], "resolved abc"],
    ["B02: a missing part", [c2], MISSING],
    [
      "B40: the same group in its other spelling",
      [
        c2,
        c3,
        info(c3, {
          initial_transaction_id: {
            accountId: GROUP.account_id,
            nonce: 0,
            scheduled: false,
            transactionValidStart: GROUP.transaction_valid_start,
          },
        }),
      ],
      "resolved abc",
    ],
    [
      "B20: two messages claim one part",
      [c2, c3, chunk(3, "X", { sequence_number: SEQ + 2 })],
      INVALID,
    ],
    [
      "identical copies of an unrelated group and of an unchunked message",
      [
        c2,
        ...[1, 2].flatMap(() => [
          info(chunk(3, "z", { sequence_number: SEQ + 5 }), {
            total: 4,
            initial_transaction_id: OTHER,
          }),
          row({ sequence_number: SEQ + 6 }),
        ]),
        c3,
      ],
      "resolved abc",
    ],
  ])("%s", async (_id, after, expected) => {
    expect(await parts(after)).toBe(expected);
    expect(await parts([...after].reverse())).toBe(expected);
  });

  const contradictions: [string, (part: Row) => Row][] = [
    ["B01 bytes", (part) => ({ ...part, message: b64("X") })],
    ["B10/B11 total", (part) => info(part, { total: 4 })],
    ["B12/B13 group", (part) => info(part, { initial_transaction_id: OTHER })],
    ["B14 unchunked", (part) => ({ ...part, chunk_info: null })],
    ["chunk number", (part) => info(part, { number: 1 })],
  ];

  it.each(contradictions)(
    "refuses other %s, in any order",
    async (_id, vary) => {
      const x3 = vary(c3);
      const x2 = vary(c2);
      expect(await parts([c2, c3, x3])).toBe(INVALID);
      expect(await parts([c2, x3, c3])).toBe(INVALID);
      // B15: the addressed part, in either window, in both, or in the message read itself.
      expect(await parts([c2, c3], [x2, c1])).toBe(INVALID);
      expect(await parts([x2, c3])).toBe(INVALID);
      expect(await parts([x2, c3], [x2, c1])).toBe(INVALID);
      // One copy in each window, of a message in neither the group nor the locator.
      const far = info(chunk(3, "z", { sequence_number: SEQ + 5 }), {
        initial_transaction_id: { ...GROUP, account_id: "0.0.11" },
      });
      expect(await parts([c2, c3, far], [c2, c1, far])).toBe("resolved abc");
      expect(await parts([c2, c3, vary(far)], [c2, c1, far])).toBe(INVALID);
      expect(await parts([c2, c3, far], [c2, c1, vary(far)])).toBe(INVALID);
    },
  );

  it("B21: a copy in another group cannot hide a second claim to a part", async () => {
    const hidden = info(c3, { initial_transaction_id: OTHER });
    const claim = chunk(3, "X", { sequence_number: SEQ + 2 });
    expect(await parts([c2, c3, hidden, claim])).toBe(INVALID);
    expect(await parts([claim, hidden, c3, c2])).toBe(INVALID);
  });

  it("keeps a well-formed row of another topic a conflict, unless its copies disagree", async () => {
    const away = { ...c3, topic_id: "0.0.999" };
    expect(await parts([c2, c3, away])).toBe(SCOPE);
    expect(await parts([c2, c3, away, away])).toBe(SCOPE);
    expect(await parts([c2, c3, away, info(away, { total: 4 })])).toBe(INVALID);
  });
});

describe("Copies of the addressed message must state one time", () => {
  const at = (part: Row, consensus_timestamp: string) => ({
    ...part,
    consensus_timestamp,
  });

  it("B31: refuses two canonical times, in either window", async () => {
    const drift = at(c2, "1700000002.000000001");
    expect(await parts([drift, c3])).toBe(INVALID);
    expect(await parts([c3, c2, drift])).toBe(INVALID);
    expect(await parts([drift, c2, c3])).toBe(INVALID);
    expect(await parts([c2, c3], [c1, drift])).toBe(INVALID);
  });

  it("does not compare a time that has other spellings", async () => {
    expect(await parts([at(c2, "1700000002.0"), c3])).toBe("resolved abc");
    expect(await parts([at(c2, "01700000002.000000000"), c3])).toBe(
      "resolved abc",
    );
  });

  it("compares the canonical copies when the message read itself is not canonical", async () => {
    const short = at(c2, "1700000002.0");
    const drift = at(c2, "1700000002.000000001");
    expect(await parts([c2, c3], [c2, c1], short)).toBe("resolved abc");
    expect(await parts([c2, c3], [drift, c1], short)).toBe(INVALID);
    expect(await parts([drift, c3], [c2, c1], short)).toBe(INVALID);
  });

  it("B30: other window rows may drift, and distinct chunks have distinct times", async () => {
    expect(await parts([c2, c3])).toBe("resolved abc");
    const drift = at(c3, "1700000009.000000000");
    expect(await parts([c2, c3, drift])).toBe("resolved abc");
    expect(await parts([c2, drift, c3])).toBe("resolved abc");
  });
});

describe("A Mirror transaction is identified by text only", () => {
  const tx = (over: Row = {}): Row => ({
    transaction_id: TX_PATH,
    result: "SUCCESS",
    consensus_timestamp: "1700000009.000000001",
    ...over,
  });
  const failed = { result: "INVALID_SIGNATURE" };
  const list = { transaction_id: [TX_PATH] };

  it.each([
    ["C30: success, at its own time", [tx()], "resolved abc"],
    ["C31: failure", [tx(failed)], FAILED],
    ["C32: a list, success", [tx(list)], INVALID],
    ["C33: a list, failure", [tx({ ...list, ...failed })], INVALID],
    [
      "success beside a list, failure",
      [tx(), tx({ ...list, ...failed })],
      INVALID,
    ],
    ["failure beside a list, success", [tx(failed), tx(list)], INVALID],
    [
      "success beside another transaction",
      [tx(), tx({ transaction_id: "0.0.78-1700000000-000000001" })],
      "resolved abc",
    ],
    [
      "success beside a row without an ID",
      [tx(), tx({ transaction_id: null })],
      "resolved abc",
    ],
    ["no matching row", [], INVALID],
  ])("%s", async (_id, transactions, expected) => {
    expect(await observe({ message: row(), transactions })).toBe(expected);
    expect(
      await observe({
        message: row(),
        transactions: [...transactions].reverse(),
      }),
    ).toBe(expected);
  });
});

const fixture = (name: string) =>
  JSON.parse(
    readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"),
  );

describe("Policy decisions over malformed Mirror evidence, basic-v1 Dataset", () => {
  const vector = fixture("datasetV1SelectedVectors.json").cases.find(
    (entry: { case_id: string }) => entry.case_id === "basic-v1",
  );
  const files: { path_rel: string; content_base64: string }[] = fixture(
    "sourceV1Materials.json",
  ).dataset["basic-v1"];
  const key: string = vector.bundle.dataset_identity.dataset_key;
  const fingerprint: string =
    vector.hash_only_receipt.evidence.dataset_fingerprint;
  const topic = "0.0.12345";
  const version = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const txId = "0.0.77@1234567890.123456789";
  const payload = Buffer.from("encrypted-publication-envelope");
  const subject = {
    kind: "dataset" as const,
    id: key,
    hedera_network: NETWORK,
  };
  const explorer = async (url: string) =>
    Response.json(
      new URL(url).pathname.startsWith("/v1/datasets/")
        ? {
            hedera_network: NETWORK,
            dataset_key: key,
            dataset_version_id: version,
            dataset_fingerprint: fingerprint,
            publication_version_transaction_id: txId,
            publication_version_message_id: `5@${topic}`,
            publication_version_topic_id: topic,
            publication_version_sequence_number: 5,
          }
        : {
            hedera_network: NETWORK,
            tx: { transaction_id: txId, message_id: `5@${topic}` },
            topic: { topic_id: topic },
            verified: true,
            hash: { match: true },
            message_binding: {
              schema_version: "vera.hcs-message-binding.v1",
              algorithm: "sha3-512",
              message_sha3_512: sha3_512Hex(payload),
              message_bytes: payload.length,
            },
            payload: {
              schema: "va:explorer_publication_receipt:v1",
              event_type: "published",
              event_version: 1,
              entity_kind: "dataset_version",
              entity_id: version,
              visibility: "public",
              proof: { dataset_key: key, fingerprint },
            },
          },
    );
  const message = (over: Row = {}): Row => ({
    topic_id: topic,
    sequence_number: 5,
    consensus_timestamp: "1234567890.123456789",
    message: payload.toString("base64"),
    ...over,
  });
  const part = (number: number, bytes: Buffer, total = 2) =>
    message({
      sequence_number: 4 + number,
      consensus_timestamp: `123456789${number}.123456789`,
      message: bytes.toString("base64"),
      chunk_info: { number, total, initial_transaction_id: txId },
    });
  const h1 = part(1, payload.subarray(0, 10));
  const h2 = part(2, payload.subarray(10));
  const h2of3 = part(2, payload.subarray(10), 3);

  async function decide(
    first: Row,
    messages: Row[] = [],
    transaction: Row = {},
  ) {
    const out = await triangulateDatasetWithPolicyV1(
      {
        explorer: {
          base_url: "https://explorer.example.test",
          fetch_impl: explorer as typeof fetch,
        },
        mirror: {
          base_urls: { testnet: MIRROR },
          fetch_impl: (async (url: string) => {
            const { pathname } = new URL(url);
            if (pathname.includes("/transactions/")) {
              const id = "0.0.77-1234567890-123456789";
              return new Response(
                body({
                  transactions: [
                    { transaction_id: id, result: "SUCCESS", ...transaction },
                  ],
                }),
              );
            }
            return new Response(
              body(pathname.endsWith("/messages") ? { messages } : first),
            );
          }) as typeof fetch,
        },
      },
      {
        bundle: vector.bundle,
        receipt: vector.hash_only_receipt,
        intent: { subject, expected: [] },
        files: files.map((file) => ({
          path_rel: file.path_rel,
          source: [Buffer.from(file.content_base64, "base64")],
        })),
      },
      {
        schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
        subject,
        report_kind: "public_triangulation",
        required_checks: [
          "dataset.source_binding",
          "dataset.bundle_consistency",
        ],
        required_assurance: ["mirror_corroboration"],
      },
    );
    return out.policy.decision;
  }

  it.each([
    ["E00: match", message(), [], {}, "allow"],
    ["E01: 5.5", message({ sequence_number: 5.5 }), [], {}, "review"],
    ["E02: other message", message({ sequence_number: 6 }), [], {}, "deny"],
    [
      "E10: 5.0000000000000001",
      message({ sequence_number: raw("5.0000000000000001") }),
      [],
      {},
      "review",
    ],
    [
      "E11: 6.0000000000000001",
      message({ sequence_number: raw("6.0000000000000001") }),
      [],
      {},
      "review",
    ],
    [
      "E12: failed transaction, ID as a list",
      message(),
      [],
      {
        transaction_id: ["0.0.77-1234567890-123456789"],
        result: "INVALID_SIGNATURE",
      },
      "review",
    ],
    [
      "failed transaction",
      message(),
      [],
      { result: "INVALID_SIGNATURE" },
      "deny",
    ],
    ["E20: two chunks", h1, [h1, h2], {}, "allow"],
    ["E21: totals 3 then 2", h1, [h1, h2of3, h2], {}, "review"],
    ["E22: totals 2 then 3", h1, [h1, h2, h2of3], {}, "review"],
  ] as [string, Row, Row[], Row, string][])(
    "%s",
    async (_id, first, messages, transaction, decision) => {
      expect(await decide(first, messages, transaction)).toBe(decision);
    },
  );
});
