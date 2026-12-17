// Shared dataset v1 edge-case vectors. The vector file is byte-identical in
// vera-anchor-js, vera-anchor-py, vera-anchor-verifier and vera-anchor-verifier-py.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { verifyDatasetV1Sources } from "../../src/profiles/dataset/sourceV1.js";
import { verifyDatasetV1Bundle, verifyDatasetV1Receipt } from "../../src/profiles/dataset/v1.js";

const VECTOR_SHA256 = "df3986b1636bd363746bd019c37296324885a25537c4021d51e6cfb06169de08";
const raw = readFileSync(new URL("./fixtures/dataset-v1-edge-vectors.json", import.meta.url), "utf8");
type Vector = Readonly<{
  case_id: string;
  topic: string;
  kind: string;
  expect: "accept" | "reject";
  bundle?: unknown;
  receipt?: unknown;
  files?: readonly { path_rel: string; content_base64: string }[];
}>;
const vectors = JSON.parse(raw) as { vector_schema: string; cases: Vector[] };
const VERIFIER_KINDS = new Set(["bundle", "receipt", "sources"]);

async function verdict(fn: () => { ok: boolean } | Promise<{ ok: boolean }>): Promise<"accept" | "reject"> {
  try {
    return (await fn()).ok ? "accept" : "reject";
  } catch {
    return "reject";
  }
}

describe("Dataset v1 edge-case vectors", () => {
  it("vector file is the shared copy", () => {
    expect(createHash("sha256").update(raw.replace(/\r\n?/g, "\n"), "utf8").digest("hex")).toBe(VECTOR_SHA256);
    expect(vectors.vector_schema).toBe("vera.dataset.edge-conformance.v1");
  });

  for (const v of vectors.cases.filter((item) => VERIFIER_KINDS.has(item.kind))) {
    it(`${v.case_id} (${v.topic}): ${v.expect}`, async () => {
      if (v.kind === "bundle") {
        expect(await verdict(() => verifyDatasetV1Bundle(v.bundle))).toBe(v.expect);
      } else if (v.kind === "receipt") {
        expect(await verdict(() => verifyDatasetV1Receipt(v.receipt))).toBe(v.expect);
      } else {
        const files = (v.files ?? []).map((file) => ({
          path_rel: file.path_rel,
          source: [new Uint8Array(Buffer.from(file.content_base64, "base64"))],
        }));
        expect(await verdict(() => verifyDatasetV1Sources({ bundle: v.bundle, files }))).toBe(v.expect);
      }
    });
  }
});
