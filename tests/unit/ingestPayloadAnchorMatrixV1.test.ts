// Ingest payload-anchor decision matrix (shared byte-for-byte with the Python SDK) and the
// browser-safety gate for "./ingest": static import closure, and identical results on Node and
// in a context without Buffer, process or require.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import vm from "node:vm";
import { build } from "esbuild";
import { describe, expect, it } from "vitest";
import * as nodeApi from "../../src/index.js";

const root = new URL("../../", import.meta.url);
const fixtureDir = new URL("fixtures/", import.meta.url);
const vectorDir = new URL("ingest-payload-anchor-v1/", fixtureDir);
const read = (url: URL) => readFileSync(url, "utf8");
const json = (url: URL) => JSON.parse(read(url)) as Record<string, any>;

const matrix = json(new URL("ingestPayloadAnchorMatrixV1.json", fixtureDir));
const chain = json(new URL("chain.json", vectorDir));
const localDecrypt = json(new URL("local_decrypt.json", vectorDir));
const selected = json(
  new URL("ingestV1SelectedVectors.json", fixtureDir),
).cases.find((c: any) => c.case_id === chain.source_case_id);
const materials = json(new URL("sourceV1Materials.json", fixtureDir));
const sha3 = (text: string) =>
  createHash("sha3-512").update(text, "utf8").digest("hex");
const messages = [
  chain.ledger_message.message_utf8,
  "conflicting-ledger-message",
  ...localDecrypt.cases.map((c: any) => c.message_utf8),
];

const fixtures = {
  matrix,
  chain,
  local_decrypt: localDecrypt,
  hazards: json(new URL("canonical_hazards.json", vectorDir)),
  payload_hash: json(new URL("payload_hash.json", vectorDir)),
  anchor_hash: json(new URL("anchor_hash.json", vectorDir)),
  bundle: selected.bundle,
  material: materials.ingest[chain.source_case_id].value,
  digests: Object.fromEntries(messages.map((m: string) => [m, sha3(m)])),
};
const fixturesJson = JSON.stringify(fixtures);
const runnerSource = read(new URL("ingestParityRunnerV1.js", fixtureDir));

async function runOnNode(): Promise<string> {
  const run = vm.runInThisContext(runnerSource) as (
    api: unknown,
    fx: unknown,
  ) => Promise<string>;
  return run(nodeApi, JSON.parse(fixturesJson));
}

type Bundled = Readonly<{ code: string; inputs: string[]; imports: string[] }>;
async function bundle(entry: string): Promise<Bundled> {
  const result = await build({
    entryPoints: [new URL(entry, root).pathname],
    bundle: true,
    platform: "browser",
    format: "iife",
    globalName: "VeraIngest",
    write: false,
    metafile: true,
    logLevel: "silent",
  });
  const inputs = Object.keys(result.metafile.inputs);
  const imports = Object.values(result.metafile.inputs).flatMap((input) =>
    input.imports.map((entry) => entry.path),
  );
  return { code: result.outputFiles[0]!.text, inputs, imports };
}

/** Evaluate the bundle with Web APIs only (WebCrypto included), and no Buffer, process or require. */
async function runInBrowserContext(code: string): Promise<string> {
  const context = vm.createContext({
    URL,
    URLSearchParams,
    AbortSignal,
    crypto: globalThis.crypto,
  });
  const copy = vm.runInContext(
    "(function (source) { return new Uint8Array(source); })",
    context,
  ) as (v: Uint8Array) => Uint8Array;
  context.TextEncoder = class {
    encode(text: string) {
      return copy(new TextEncoder().encode(text));
    }
  };
  context.TextDecoder = class {
    private readonly inner: TextDecoder;
    constructor(label?: string, options?: TextDecoderOptions) {
      this.inner = new TextDecoder(label, options);
    }
    decode(bytes: Uint8Array) {
      return this.inner.decode(bytes);
    }
  };
  expect(
    vm.runInContext(
      "[typeof Buffer, typeof process, typeof require, typeof fetch]",
      context,
    ),
  ).toEqual(["undefined", "undefined", "undefined", "undefined"]);
  vm.runInContext(code, context);
  context.__runner = vm.runInContext(runnerSource, context);
  context.__fixtures = fixturesJson;
  return (await vm.runInContext(
    "__runner(VeraIngest, JSON.parse(__fixtures))",
    context,
  )) as string;
}

describe("Ingest payload-anchor decision matrix", () => {
  it("pins the shared matrix file", () => {
    expect(
      createHash("sha256")
        .update(read(new URL("ingestPayloadAnchorMatrixV1.json", fixtureDir)))
        .digest("hex"),
    ).toBe(MATRIX_SHA256);
  });

  it("runs every cell with the expected aggregate, findings and summary", async () => {
    const out = JSON.parse(await runOnNode()).matrix as Record<string, any>;
    const mismatches = [];
    for (const cell of matrix.cells) {
      const got = out[cell.id];
      const actual = {
        consistency: got.consistency,
        findings: got.findings,
        payload_anchor: got.payload_anchor,
        validation: got.validation,
        aggregate_current: got.aggregate_current,
      };
      // Every cell also builds a portable report that validates and keeps its aggregate.
      const expected = {
        ...cell.expect,
        validation: "valid",
        aggregate_current: cell.expect.consistency,
      };
      if (JSON.stringify(actual) !== JSON.stringify(expected))
        mismatches.push({ id: cell.id, actual, expected });
    }
    expect(mismatches).toEqual([]);
    expect(out.baseline_core_attested.claim_boundary).toEqual({
      ignored_key_rule: "core-ignore-hash-keys-v1",
      excluded_paths: matrix.baseline_claim_boundary,
      excluded_paths_truncated: false,
      payload_bytes_committed: false,
      hash_limits: "core-default",
    });
  }, 60_000);

  it("never records an independent basis without a passing local decrypt", async () => {
    const out = JSON.parse(await runOnNode()).matrix as Record<string, any>;
    for (const cell of matrix.cells) {
      const got = out[cell.id];
      if (got.payload_anchor.ledger_basis === "local_decrypt") {
        expect([
          cell.id,
          got.findings["ingest.payload_anchor.ledger_decrypt"],
        ]).toEqual([cell.id, "pass"]);
      }
    }
  }, 60_000);
});

const targets = [
  { name: "src/ingest.ts", entry: "src/ingest.ts", enabled: true },
  {
    name: "dist/ingest.js",
    entry: "dist/ingest.js",
    enabled: existsSync(new URL("dist/ingest.js", root)),
  },
];

describe("Ingest browser-safe export: closure and parity", () => {
  for (const target of targets) {
    describe.runIf(target.enabled)(`bundle of ${target.name}`, () => {
      it("has no node:* import, no Buffer and no policy, execution or standards module", async () => {
        const built = await bundle(target.entry);
        expect(
          built.imports.filter(
            (path) =>
              path.startsWith("node:") ||
              /^(crypto|path|fs|zlib|buffer)$/.test(path),
          ),
        ).toEqual([]);
        expect(built.inputs.filter((path) => path.startsWith("node:"))).toEqual(
          [],
        );
        expect(
          built.inputs.filter((path) =>
            /(policy|execution|standards|zlib)/i.test(path),
          ),
        ).toEqual([]);
        expect(
          built.inputs.some((path) => path.endsWith("hasher/browser.js")),
        ).toBe(true);
        expect(
          built.inputs.some((path) => path.endsWith("hasher/node.js")),
        ).toBe(false);
        expect(built.code).not.toMatch(/\brequire\(/);
        expect(built.code).not.toMatch(
          /\bBuffer\s*[.(]|globalThis\.Buffer|typeof Buffer/,
        );
      }, 30_000);

      it("matches the Node '.' export on every vector and matrix cell without Buffer", async () => {
        const built = await bundle(target.entry);
        const [onNode, inBrowser] = await Promise.all([
          runOnNode(),
          runInBrowserContext(built.code),
        ]);
        expect(inBrowser).toBe(onNode);
      }, 90_000);
    });
  }
});

const MATRIX_SHA256 =
  "ca6eec60138ce94bf7dc387f365c0dac0c5b28b22c8f46e71be583c02f7af74b";
