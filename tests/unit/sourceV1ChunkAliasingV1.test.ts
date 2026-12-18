// Chunk-aliasing gate: a source that reuses one buffer across yields (mutating it after each
// yield) must give the same result as fresh buffers, on "." and on the browser bundle.
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { build } from "esbuild";
import { describe, expect, it } from "vitest";
import * as nodeApi from "../../src/index.js";
import { sourceV1HashFile } from "../../src/profiles/sourceV1Helpers.js";

const root = new URL("../../", import.meta.url);
const json = (name: string) => JSON.parse(readFileSync(new URL(`fixtures/${name}`, import.meta.url), "utf8"));
const selected = json("datasetV1SelectedVectors.json");
const materials = json("sourceV1Materials.json");

// Plain script evaluated in both realms; builds all bytes itself.
const script = `(async function (api, fx) {
  const enc = new TextEncoder();
  const fromB64 = (t) => { const B="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; const c=t.replace(/=+$/,""); const o=[]; let a=0,b=0; for (const ch of c){a=(a<<6)|B.indexOf(ch);b+=6;if(b>=8){b-=8;o.push((a>>b)&0xff);}} return Uint8Array.from(o); };
  const parts = (bytes, n) => { const r=[]; for (let i=0;i<bytes.length;i+=n) r.push(bytes.slice(i,i+n)); return r; };
  const fresh = (list) => (async function* () { for (const p of list) yield p.slice(); })();
  const reused = (list) => (async function* () {
    const buf = new Uint8Array(Math.max(1, ...list.map((p) => p.length)));
    for (const p of list) { buf.set(p); yield buf.subarray(0, p.length); buf.fill(0x5a); }
  })();
  const attempt = async (f) => { try { return await f(); } catch (e) { return { threw: String(e && e.message) }; } };
  const out = { text: {}, dataset: {} };
  const text = enc.encode("line one\\r\\nline two\\rline three\\n\\u00e9\\r\\n");
  for (const n of [1, 3, 7]) {
    for (const mode of ["fresh", "reused"]) {
      const make = mode === "fresh" ? fresh : reused;
      out.text[n + mode] = await attempt(() => api.sourceV1HashFile(make(parts(text, n)), 1 << 20, true));
    }
  }
  for (const c of fx.selected.cases) {
    const files = fx.materials.dataset[c.case_id];
    for (const mode of ["fresh", "reused"]) {
      const make = mode === "fresh" ? fresh : reused;
      out.dataset[c.case_id + mode] = await attempt(() => api.verifyDatasetV1Sources({
        bundle: c.bundle, receipt: c.hash_only_receipt,
        files: files.map((f) => ({ path_rel: f.path_rel, source: make(parts(fromB64(f.content_base64), 2)) })),
      }));
    }
  }
  return JSON.stringify(out);
})`;

async function bundled(): Promise<string> {
  const result = await build({
    stdin: {
      contents: `export { sourceV1HashFile } from "./src/profiles/sourceV1Helpers.ts";\nexport * from "./src/dataset.ts";`,
      resolveDir: root.pathname, sourcefile: "entry.ts", loader: "ts",
    },
    bundle: true, platform: "browser", format: "iife", globalName: "Api", write: false, logLevel: "silent",
  });
  return result.outputFiles[0]!.text;
}

function check(raw: string) {
  const out = JSON.parse(raw) as { text: Record<string, any>; dataset: Record<string, any> };
  for (const n of [1, 3, 7]) {
    expect(out.text[`${n}reused`]).toEqual(out.text[`${n}fresh`]);
    expect(out.text[`${n}fresh`].sha3_512).toMatch(/^[0-9a-f]{128}$/);
    expect(out.text[`${n}fresh`].bytes).toBe(out.text["1fresh"].bytes);
    expect(out.text[`${n}fresh`].sha3_512).toBe(out.text["1fresh"].sha3_512);
  }
  const ids = selected.cases.map((c: any) => c.case_id as string);
  expect(ids.length).toBeGreaterThanOrEqual(4);
  for (const id of ids) {
    expect(out.dataset[`${id}fresh`].ok, id).toBe(true);
    expect(out.dataset[`${id}reused`]).toEqual(out.dataset[`${id}fresh`]);
  }
}

describe("source chunk aliasing", () => {
  const fx = { selected, materials };
  it('"." : reused buffer equals fresh buffers (text normalisation + Dataset sources)', async () => {
    const run = vm.runInThisContext(script) as (a: unknown, f: unknown) => Promise<string>;
    check(await run({ ...nodeApi, sourceV1HashFile }, JSON.parse(JSON.stringify(fx))));
  });
  it("browser bundle in a vm without Buffer: reused buffer equals fresh buffers", async () => {
    const code = await bundled();
    const context = vm.createContext({ URL, URLSearchParams, AbortSignal });
    const copy = vm.runInContext("(function (s) { return new Uint8Array(s); })", context) as (v: Uint8Array) => Uint8Array;
    context.TextEncoder = class { encode(t: string) { return copy(new TextEncoder().encode(t)); } };
    context.TextDecoder = class {
      private readonly inner: TextDecoder;
      constructor(l?: string, o?: TextDecoderOptions) { this.inner = new TextDecoder(l, o); }
      decode(b: Uint8Array) { return this.inner.decode(b); }
    };
    expect(vm.runInContext("[typeof Buffer, typeof process, typeof require]", context)).toEqual(["undefined", "undefined", "undefined"]);
    vm.runInContext(code, context);
    context.__fx = JSON.stringify(fx);
    check((await vm.runInContext(`${script}(Api, JSON.parse(__fx))`, context)) as string);
  }, 30_000);
  it("direct: reused view yields the fresh-buffer result", async () => {
    const buf = new Uint8Array(4);
    const src = (async function* () { for (const b of [0x61, 0x62]) { buf[0] = b; yield buf.subarray(0, 1); buf.fill(0x5a); } })();
    const r = await sourceV1HashFile(src, 100, true);
    const ref = await sourceV1HashFile((async function* () { yield Uint8Array.of(0x61); yield Uint8Array.of(0x62); })(), 100, true);
    expect(r).toEqual(ref);
  });
});
