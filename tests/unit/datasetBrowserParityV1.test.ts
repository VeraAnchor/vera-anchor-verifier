// Browser-safe Dataset export ("./dataset"): closure gate and parity gate.
// The runner script is shared with the Node path; it only touches the SDK API and standard
// ECMAScript/Web globals. The browser path executes the esbuild bundle in a node:vm context that
// has no Buffer, process or require.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import vm from "node:vm";
import { build } from "esbuild";
import { describe, expect, it } from "vitest";
import * as nodeApi from "../../src/index.js";

const root = new URL("../../", import.meta.url);
const read = (path: string | URL) => readFileSync(path, "utf8");
const json = (path: string | URL) =>
  JSON.parse(read(path)) as Record<string, any>;
const b64 = (bytes: Uint8Array | string) =>
  Buffer.from(bytes as never).toString("base64");

const mainnetDir = new URL(
  "tests/integration/fixtures/conformance/dataset/mainnet/2026-10-30/",
  root,
);
const sourceDir = new URL("source/", mainnetDir);
const pinned = json(
  new URL("fixtures/portableReportDigestV1Pinned.json", import.meta.url),
);
const MESSAGE_TEXT = "authorized-private-evidence-envelope";
const MIRROR_PARTS = [
  Buffer.from("chunk-one-of-two|"),
  Buffer.from("chunk-two-of-two"),
];

const fixtures = {
  selected: json(
    new URL("fixtures/datasetV1SelectedVectors.json", import.meta.url),
  ),
  materials: json(new URL("fixtures/sourceV1Materials.json", import.meta.url)),
  edge: json(new URL("fixtures/dataset-v1-edge-vectors.json", import.meta.url)),
  mainnet: {
    bundle: json(new URL("bundle.json", mainnetDir)),
    receipt: json(new URL("receipt.json", mainnetDir)),
    producer_prefix: "verification_demo",
    files: readdirSync(sourceDir)
      .sort()
      .map((name) => ({
        path_rel: name,
        content_base64: b64(readFileSync(new URL(name, sourceDir))),
      })),
  },
  authorized: {
    topic: "0.0.12345",
    sequence: 7,
    tx: "0.0.77@1234567890.123456789",
    actor: "22222222-2222-4222-8222-222222222222",
    version: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    message_text: MESSAGE_TEXT,
    message_base64: b64(MESSAGE_TEXT),
    message_sha3_512: createHash("sha3-512").update(MESSAGE_TEXT).digest("hex"),
  },
  mirror: {
    topic: "0.0.54321",
    parts_base64: MIRROR_PARTS.map((part) => b64(part)),
  },
  pinned: { case_id: pinned.case_id },
};
const fixturesJson = JSON.stringify(fixtures);
const runnerSource = read(
  new URL("fixtures/datasetParityRunnerV1.js", import.meta.url),
);

type Bundled = Readonly<{ code: string; inputs: string[]; imports: string[] }>;
async function bundle(entry: string): Promise<Bundled> {
  const result = await build({
    entryPoints: [new URL(entry, root).pathname],
    bundle: true,
    platform: "browser",
    format: "iife",
    globalName: "VeraDataset",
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

/** Evaluate the bundle without Buffer, process or require; host helpers copy bytes into this realm. */
async function runInBrowserContext(code: string): Promise<string> {
  const context = vm.createContext({ URL, URLSearchParams, AbortSignal });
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
      "[typeof Buffer, typeof process, typeof require, typeof atob, typeof fetch]",
      context,
    ),
  ).toEqual(["undefined", "undefined", "undefined", "undefined", "undefined"]);
  vm.runInContext(code, context);
  context.__runner = vm.runInContext(runnerSource, context);
  context.__fixtures = fixturesJson;
  return (await vm.runInContext(
    "__runner(VeraDataset, JSON.parse(__fixtures))",
    context,
  )) as string;
}

async function runOnNode(): Promise<string> {
  const run = vm.runInThisContext(runnerSource) as (
    api: unknown,
    fx: unknown,
  ) => Promise<string>;
  return run(nodeApi, JSON.parse(fixturesJson));
}

function firstDifference(a: string, b: string): string {
  const left = JSON.parse(a) as Record<string, Record<string, unknown>>;
  const right = JSON.parse(b) as Record<string, Record<string, unknown>>;
  for (const section of Object.keys(left)) {
    const sa = left[section] as Record<string, unknown>;
    const sb = right[section] as Record<string, unknown>;
    if (JSON.stringify(sa) === JSON.stringify(sb)) continue;
    for (const key of Object.keys(sa ?? {})) {
      if (JSON.stringify(sa[key]) !== JSON.stringify(sb?.[key]))
        return `${section}.${key}`;
    }
    return section;
  }
  return "none";
}

const targets = [
  { name: "src/dataset.ts", entry: "src/dataset.ts", enabled: true },
  {
    name: "dist/dataset.js",
    entry: "dist/dataset.js",
    enabled: existsSync(new URL("dist/dataset.js", root)),
  },
];

describe("Dataset v1 browser-safe export: closure and parity", () => {
  it("the shared edge-vector file is the pinned copy", () => {
    const raw = read(
      new URL("fixtures/dataset-v1-edge-vectors.json", import.meta.url),
    );
    expect(
      createHash("sha256").update(raw.replace(/\r\n?/g, "\n")).digest("hex"),
    ).toBe("df3986b1636bd363746bd019c37296324885a25537c4021d51e6cfb06169de08");
  });

  for (const target of targets) {
    describe.runIf(target.enabled)(`bundle of ${target.name}`, () => {
      it("builds for the browser with no node:* import and no excluded module", async () => {
        const built = await bundle(target.entry);
        const nodeImports = built.imports.filter(
          (path) =>
            path.startsWith("node:") ||
            /^(crypto|path|fs|zlib|buffer)$/.test(path),
        );
        expect(nodeImports).toEqual([]);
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
        expect(built.code).not.toMatch(/\bBuffer\s*[.(]/);
      }, 30_000);

      it("matches the Node '.' export on every golden vector, with no Buffer/process/require", async () => {
        const built = await bundle(target.entry);
        const [onNode, inBrowser] = await Promise.all([
          runOnNode(),
          runInBrowserContext(built.code),
        ]);
        expect(firstDifference(onNode, inBrowser)).toBe("none");
        expect(inBrowser).toBe(onNode);

        const parsed = JSON.parse(inBrowser);
        for (const [id, entry] of Object.entries<any>(parsed.selected)) {
          expect(entry.bundle.ok, id).toBe(true);
          expect(entry.receipt.ok, id).toBe(true);
          expect(entry.sources.ok, id).toBe(true);
          expect(
            entry.report.findings.every((f: any) => f.outcome === "pass"),
            id,
          ).toBe(true);
          expect(entry.portable.validation.status, id).toBe("valid");
        }
        expect(Object.keys(parsed.selected).length).toBeGreaterThanOrEqual(4);
        for (const [id, entry] of Object.entries<any>(parsed.edge))
          expect(entry.verdict, id).toBe(entry.expect);
        expect(Object.keys(parsed.edge).length).toBeGreaterThanOrEqual(50);
        expect(parsed.mainnet.sources.ok).toBe(true);
        expect(
          parsed.mainnet.report.findings.filter(
            (f: any) => f.outcome === "fail",
          ),
        ).toEqual([]);
        expect(parsed.authorized.triangulation.resolution).toMatchObject({
          authorized_core: "resolved",
          hedera_mirror: "resolved",
        });
        expect(parsed.authorized.portable.validation.status).toBe("valid");
        expect(parsed.mirror.chunked.status).toBe("resolved");
        const hashed = parsed.mirror.chunked.observation.facts.find(
          (f: any) => f.key === "publication.message_sha3_512",
        );
        expect(hashed.value).toBe(
          createHash("sha3-512")
            .update(Buffer.concat(MIRROR_PARTS))
            .digest("hex"),
        );
        expect(parsed.pinned).toBe(pinned.report_sha3_512);
      }, 45_000);
    });
  }

  it("pins one portable-report digest as a fixed 128-hex value", () => {
    expect(pinned.report_sha3_512).toMatch(/^[0-9a-f]{128}$/);
  });
});
