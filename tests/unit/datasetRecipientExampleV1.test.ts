import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import {
  cp,
  mkdtemp,
  readdir,
  readFile,
  rm,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import * as sdk from "../../src/index.js";
import { runVerifierCliV1 } from "../../src/cli/commandV1.js";

// The example is plain JavaScript shipped to consumers; it receives the SDK as an
// argument, so these tests drive it with the real verifier built from src/.
const exampleUrl = new URL(
  "../../examples/dataset-recipient.mjs",
  import.meta.url,
).href;
const example: any = await import(exampleUrl);
const base = fileURLToPath(
  new URL("../../examples/dataset-recipient/", import.meta.url),
);

type Release = "r1" | "r2";
const filesOf = (release: Release) =>
  join(base, "deliveries", release, "files");

async function json(path: string): Promise<any> {
  return JSON.parse(await readFile(path, "utf8"));
}
const reference = (release: Release) =>
  json(join(base, "trusted", `${release}.reference.json`));
const bundle = (release: Release) =>
  json(join(base, "deliveries", release, "bundle.json"));

/** A private copy of one release's files that a case may then alter. */
async function delivery<T>(
  release: Release,
  run: (dir: string) => Promise<T>,
): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "va-recipient-"));
  try {
    await cp(filesOf(release), dir, { recursive: true });
    return await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function receive(input: {
  reference: unknown;
  bundle: unknown;
  deliveryDir: string;
}) {
  const result = await example.receiveDataset(sdk, input);
  // Mismatch detail uses names relative to the delivery folder only.
  expect(JSON.stringify(result.summary)).not.toContain(input.deliveryDir);
  return result;
}

function finding(summary: any, check: string) {
  return summary.verifier.findings.find((f: any) => f.check_id === check);
}

/** The stock CLI, given the recipient's inventory as its source list. */
async function cli(dir: string, release: Release, candidate: Release) {
  const work = await mkdtemp(join(tmpdir(), "va-recipient-cli-"));
  try {
    const trusted = await reference(release);
    const save = async (name: string, data: unknown) => {
      const file = join(work, name);
      await writeFile(file, JSON.stringify(data), "utf8");
      return file;
    };
    const lines: string[] = [];
    const code = await runVerifierCliV1(
      [
        "verify",
        "dataset",
        "--bundle",
        join(base, "deliveries", candidate, "bundle.json"),
        "--sources",
        await save("sources.json", { paths: trusted.inventory }),
        "--source-root",
        dir,
        "--intent",
        await save("intent.json", trusted.intent),
        "--policy",
        await save("policy.json", trusted.policy),
      ],
      (line) => lines.push(line),
    );
    return { code, output: JSON.parse(lines[0]!) };
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

// A valid file name that contains a literal U+FFFD (UTF-8 ef bf bd).
const NOTE = "\ufffd.txt";
// Raw entry names that are not UTF-8 need a file system that stores names as bytes.
const rawByteNames =
  process.platform !== "win32" && process.platform !== "darwin";

type Received = { reference: any; bundle: any; deliveryDir: string };

/**
 * R2 plus one expected file named NOTE, with its own trusted reference. The
 * commitments below were computed independently of this suite for that release.
 */
async function noteRelease<T>(run: (input: Received) => Promise<T>): Promise<T> {
  return delivery("r2", async (dir) => {
    await writeFile(join(dir, NOTE), "expected synthetic note\n");
    const trusted = await reference("r2");
    trusted.inventory.push(NOTE);
    trusted.intent.expected[0].digest =
      "7274997f692a3659e519da470127e92d4806810bb30b2b827dd05e20c0679685f53feebdfc03548848ca79ad49a5f7a8945d1a8f72ddaf4e982e13cf0c6f1b2f";
    const candidate = await bundle("r2");
    candidate.files.push({
      path_rel: NOTE,
      bytes: 24,
      sha3_512:
        "bbdc9dcdc0e5a60ceb007623e99278864f56cdf163fd702f6914dba7ee2e4b71aa3fecab8c5d6f572f7bc3f77adcfd19e9d339f9b19a75e56f9d70c093c84384",
      leaf_hash:
        "f1c259aa438688d60ea68dc29b033dca23b2fba7abe7979ee29598fca07a5d9ea33b8014bfa2ddb77feb9e41cd3b0a1b687eec860b1d1a05cf2e11a9fed04d58",
    });
    candidate.merkle = {
      leaf_count: 4,
      root: "084d743258f80ded647a1063f10a3d27946084685e773a3faecaca60798662005da713af3ee28b199006567916f2abd730144169a040f99928800e5bb5756caa",
    };
    candidate.summary = { file_count: 4, total_bytes: 954 };
    return run({ reference: trusted, bundle: candidate, deliveryDir: dir });
  });
}

/**
 * Adds an unlisted file whose raw name is ff 2e 74 78 74. That is not UTF-8, and
 * lossy decoding turns it into NOTE. Removed by its raw name afterwards.
 */
async function withRawByteEntry<T>(dir: string, run: () => Promise<T>) {
  const raw = Buffer.concat([
    Buffer.from(`${dir}/`),
    Buffer.from([0xff]),
    Buffer.from(".txt"),
  ]);
  await writeFile(raw, "unlisted\n", { flag: "wx" });
  try {
    return await run();
  } finally {
    await unlink(raw);
  }
}

describe("dataset recipient example: acceptance cases A-G", () => {
  it("case A: R2 delivery containing R1 findings is blocked", async () => {
    await delivery("r2", async (dir) => {
      await cp(
        join(filesOf("r1"), "findings.csv"),
        join(dir, "findings.csv"),
      );
      const { summary, files } = await receive({
        reference: await reference("r2"),
        bundle: await bundle("r2"),
        deliveryDir: dir,
      });
      expect(summary.outcome).toBe("deny");
      expect(summary.verifier.decision).toBe("deny");
      expect(finding(summary, "dataset.source_binding")).toMatchObject({
        outcome: "fail",
        reason_code: "SOURCE_MISMATCH",
      });
      expect(summary.verifier.differs_from_bundle).toEqual(["findings.csv"]);
      // The inventory is complete; only the verifier catches this one.
      expect(summary.folder.decision).toBe("allow");
      expect(files).toBeNull();
      const stock = await cli(dir, "r2", "r2");
      expect(stock.code).toBe(1);
      expect(stock.output.result.policy.decision).toBe("deny");
    });
  });

  it("case B: internally valid R1 with its own evidence is blocked against trusted R2", async () => {
    await delivery("r1", async (dir) => {
      const { summary, files } = await receive({
        reference: await reference("r2"),
        bundle: await bundle("r1"),
        deliveryDir: dir,
      });
      expect(summary.outcome).toBe("deny");
      expect(summary.verifier.decision).toBe("deny");
      // R1 is self-consistent: the only finding that is not a pass is the release commitment
      // (receipt_binding is indeterminate because the example supplies no receipt).
      expect(
        summary.verifier.findings.filter((f: any) => f.outcome === "fail"),
      ).toEqual([
        {
          check_id: "intent.commitment.bundle_digest",
          outcome: "fail",
          reason_code: "EXPECTED_DIGEST_MISMATCH",
        },
      ]);
      expect(summary.verifier.differs_from_bundle).toEqual([]);
      expect(summary.folder.decision).toBe("allow");
      expect(files).toBeNull();
    });
  });

  it("case C: R2 delivery missing scope.json is blocked", async () => {
    await delivery("r2", async (dir) => {
      await rm(join(dir, "scope.json"));
      const { summary, files } = await receive({
        reference: await reference("r2"),
        bundle: await bundle("r2"),
        deliveryDir: dir,
      });
      expect(summary.outcome).toBe("deny");
      expect(summary.folder).toMatchObject({
        decision: "deny",
        missing: ["scope.json"],
        unexpected: [],
        unsupported: [],
      });
      expect(summary.verifier.decision).toBe("deny");
      expect(files).toBeNull();
      // The stock CLI cannot open the listed file and reports an operational
      // failure, not a denial, and does not name the file.
      const stock = await cli(dir, "r2", "r2");
      expect(stock.code).toBe(70);
      expect(stock.output.error).toEqual({ code: "CLI_OPERATION_FAILED" });
    });
  });

  it("case D: complete intended R2 is allowed and consumed from verified bytes", async () => {
    await delivery("r2", async (dir) => {
      const { summary, files } = await receive({
        reference: await reference("r2"),
        bundle: await bundle("r2"),
        deliveryDir: dir,
      });
      expect(summary.outcome).toBe("allow");
      expect(summary.verifier).toMatchObject({
        decision: "allow",
        reason_codes: [],
        differs_from_bundle: [],
      });
      expect(summary.folder).toMatchObject({
        decision: "allow",
        missing: [],
        unexpected: [],
        unsupported: [],
        truncated: false,
      });
      expect([...files.keys()].sort()).toEqual([
        "findings.csv",
        "report.txt",
        "scope.json",
      ]);
      // Consumption does not go back to disk: it still works once the folder is gone.
      await rm(dir, { recursive: true, force: true });
      expect(example.summarizeAssessment(files)).toEqual({
        release: "R2",
        tests: 8,
        closed: 7,
        open: ["T08"],
      });
    });
  });

  it("case E: complete R2 plus stale old-findings.csv is blocked for whole-folder use", async () => {
    await delivery("r2", async (dir) => {
      await cp(
        join(filesOf("r1"), "findings.csv"),
        join(dir, "old-findings.csv"),
      );
      const { summary, files } = await receive({
        reference: await reference("r2"),
        bundle: await bundle("r2"),
        deliveryDir: dir,
      });
      // Listed files verify; the folder as a whole is not what was expected.
      expect(summary.verifier.decision).toBe("allow");
      expect(summary.folder).toMatchObject({
        decision: "deny",
        missing: [],
        unexpected: ["old-findings.csv"],
      });
      expect(summary.outcome).toBe("deny");
      expect(files).toBeNull();
      // The stock CLI verifies listed files only, so it allows this folder.
      const stock = await cli(dir, "r2", "r2");
      expect(stock.code).toBe(0);
      expect(stock.output.result.policy.decision).toBe("allow");
    });
  });

  it("case F: valid R1 is allowed against an independently authorized R1 reference", async () => {
    await delivery("r1", async (dir) => {
      const { summary, files } = await receive({
        reference: await reference("r1"),
        bundle: await bundle("r1"),
        deliveryDir: dir,
      });
      expect(summary.outcome).toBe("allow");
      expect(summary.verifier.decision).toBe("allow");
      expect(summary.folder.decision).toBe("allow");
      expect(example.summarizeAssessment(files)).toEqual({
        release: "R1",
        tests: 8,
        closed: 7,
        open: ["T04"],
      });
    });
  });

  it("case G: correct subject with a wrong expected digest is blocked", async () => {
    await delivery("r2", async (dir) => {
      const trusted = await reference("r2");
      trusted.intent.expected[0].digest = "0".repeat(128);
      const { summary, files } = await receive({
        reference: trusted,
        bundle: await bundle("r2"),
        deliveryDir: dir,
      });
      expect(summary.outcome).toBe("deny");
      expect(summary.verifier.decision).toBe("deny");
      expect(finding(summary, "intent.subject")).toBeUndefined();
      expect(finding(summary, "intent.commitment.bundle_digest")).toMatchObject(
        { outcome: "fail", reason_code: "EXPECTED_DIGEST_MISMATCH" },
      );
      expect(summary.folder.decision).toBe("allow");
      expect(files).toBeNull();
    });
  });
});

// The command itself imports the built package, so it runs only after `npm run build`.
const built = existsSync(new URL("../../dist/index.js", import.meta.url));

function runExample(
  args: string[],
  script = fileURLToPath(exampleUrl),
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((done) => {
    execFile(process.execPath, [script, ...args], (error, stdout, stderr) =>
      done({ code: error ? Number(error.code) : 0, stdout, stderr }),
    );
  });
}

// CI builds before it tests, so there a missing build is a failure and not a skip.
describe.runIf(Boolean(process.env.CI))(
  "dataset recipient example: CI prerequisites",
  () => {
    it("has the built package, so the command tests are not skipped", () => {
      expect(built).toBe(true);
    });
  },
);

// Each case starts one or more node processes, which can take seconds on a busy runner.
describe.skipIf(!built)("dataset recipient example: command (built package)", { timeout: 60_000 }, () => {
  const trusted = (release: Release) =>
    join(base, "trusted", `${release}.reference.json`);
  const candidate = (release: Release) =>
    join(base, "deliveries", release, "bundle.json");

  it("exits 0 and prints what it consumed for the intended R2 delivery", async () => {
    const { code, stdout } = await runExample([
      trusted("r2"),
      candidate("r2"),
      filesOf("r2"),
    ]);
    const output = JSON.parse(stdout);
    expect(code).toBe(0);
    expect(output.outcome).toBe("allow");
    expect(output.consumed).toEqual({
      release: "R2",
      tests: 8,
      closed: 7,
      open: ["T08"],
    });
  });

  it("exits 1 and consumes nothing when R1 arrives in place of trusted R2", async () => {
    const { code, stdout } = await runExample([
      trusted("r2"),
      candidate("r1"),
      filesOf("r1"),
    ]);
    const output = JSON.parse(stdout);
    expect(code).toBe(1);
    expect(output.outcome).toBe("deny");
    expect(output.consumed).toBeNull();
  });

  it("separates invalid input (64) from operational failure (70) without echoing paths", async () => {
    expect((await runExample([trusted("r2")])).code).toBe(64);
    const invalid = await runExample([
      candidate("r2"),
      candidate("r2"),
      filesOf("r2"),
    ]);
    expect(invalid.code).toBe(64);
    expect(JSON.parse(invalid.stdout).error.code).toBe("INPUT_INVALID");
    const failed = await runExample([
      trusted("r2"),
      join(base, "deliveries", "r2", "absent.json"),
      filesOf("r2"),
    ]);
    expect(failed.code).toBe(70);
    expect(JSON.parse(failed.stdout).error).toEqual({
      code: "OPERATION_FAILED",
      cause: "ENOENT",
    });
    expect(failed.stdout).not.toContain(base);
  });

  it.skipIf(!rawByteNames)(
    "exits 1 and consumes nothing when a non-UTF-8 entry name decodes to an expected name",
    async () => {
      await noteRelease(async (input) => {
        const work = await mkdtemp(join(tmpdir(), "va-recipient-cmd-"));
        try {
          const args = [
            join(work, "reference.json"),
            join(work, "bundle.json"),
            input.deliveryDir,
          ];
          await writeFile(args[0]!, JSON.stringify(input.reference), "utf8");
          await writeFile(args[1]!, JSON.stringify(input.bundle), "utf8");
          const control = await runExample(args);
          expect(control.code).toBe(0);
          expect(JSON.parse(control.stdout).consumed.release).toBe("R2");
          await withRawByteEntry(input.deliveryDir, async () => {
            const { code, stdout } = await runExample(args);
            const output = JSON.parse(stdout);
            expect(code).toBe(1);
            expect(output.verifier.decision).toBe("allow");
            expect(output.folder.decision).toBe("deny");
            expect(output.outcome).toBe("deny");
            expect(output.consumed).toBeNull();
          });
        } finally {
          await rm(work, { recursive: true, force: true });
        }
      });
    },
    // Two runs of the command in one test.
    30_000,
  );

  // Automation gates on the exit status, so the cases below pin what each status means.
  const args = (release: Release, dir: string) => [
    trusted("r2"),
    candidate(release),
    dir,
  ];
  /** Parsed output of a run that must not admit anything. */
  function blocked(
    run: { code: number; stdout: string; stderr: string },
    code: number,
    dir: string,
  ) {
    expect(run.code).toBe(code);
    expect(run.stdout + run.stderr).not.toContain(dir);
    const output = JSON.parse(run.stdout);
    expect(output.outcome).not.toBe("allow");
    expect(output.consumed ?? null).toBeNull();
    return output;
  }

  it("exits 0 for R1 only against an independently authorized R1 reference", async () => {
    const { code, stdout } = await runExample([
      trusted("r1"),
      candidate("r1"),
      filesOf("r1"),
    ]);
    const output = JSON.parse(stdout);
    expect(code).toBe(0);
    expect(output.outcome).toBe("allow");
    expect(output.verifier.decision).toBe("allow");
    expect(output.folder.decision).toBe("allow");
    expect(output.consumed.release).toBe("R1");
  });

  it("exits 1 and consumes nothing for a modified file, a missing file and an extra file", async () => {
    await delivery("r2", async (dir) => {
      await cp(join(filesOf("r1"), "findings.csv"), join(dir, "findings.csv"));
      const output = blocked(await runExample(args("r2", dir)), 1, dir);
      expect(output.verifier.differs_from_bundle).toEqual(["findings.csv"]);
      expect(output.folder.decision).toBe("allow");
    });
    await delivery("r2", async (dir) => {
      await rm(join(dir, "scope.json"));
      const output = blocked(await runExample(args("r2", dir)), 1, dir);
      expect(output.folder.missing).toEqual(["scope.json"]);
    });
    await delivery("r2", async (dir) => {
      await cp(
        join(filesOf("r1"), "findings.csv"),
        join(dir, "old-findings.csv"),
      );
      const output = blocked(await runExample(args("r2", dir)), 1, dir);
      expect(output.verifier.decision).toBe("allow");
      expect(output.folder.unexpected).toEqual(["old-findings.csv"]);
    });
  });

  it("never exits 0 for help flags, extra arguments or a missing delivery folder", async () => {
    const good = args("r2", filesOf("r2"));
    for (const argv of [[], ["--help"], ["-h"], [...good, "--force"]]) {
      const run = await runExample(argv);
      expect(run.code).toBe(64);
      expect(run.stdout).toBe("");
    }
    const absent = join(base, "deliveries", "r2", "absent");
    const output = blocked(await runExample(args("r2", absent)), 70, base);
    expect(output.error).toEqual({ code: "OPERATION_FAILED", cause: "ENOENT" });
  });

  it("does not accept a saved allow result or unparsable text in place of the bundle", async () => {
    const work = await mkdtemp(join(tmpdir(), "va-recipient-cmd-"));
    try {
      const saved = await runExample(args("r2", filesOf("r2")));
      expect(saved.code).toBe(0);
      const replay = join(work, "saved-result.json");
      await writeFile(replay, saved.stdout, "utf8");
      const replayed = await runExample([trusted("r2"), replay, filesOf("r2")]);
      expect(replayed.code).not.toBe(0);
      blocked(replayed, replayed.code, work);

      const garbage = join(work, "bundle.json");
      await writeFile(garbage, "not json", "utf8");
      const output = blocked(
        await runExample([trusted("r2"), garbage, filesOf("r2")]),
        64,
        work,
      );
      expect(output.error).toEqual({ code: "INPUT_INVALID" });
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  });

  it("exits 70 and decides nothing when the verifier package cannot be loaded", async () => {
    // A copy outside the package cannot resolve the package, as in a checkout without a build.
    const work = await mkdtemp(join(tmpdir(), "va-recipient-cmd-"));
    try {
      const script = join(work, "dataset-recipient.mjs");
      await cp(fileURLToPath(exampleUrl), script);
      const run = await runExample(args("r2", filesOf("r2")), script);
      const output = blocked(run, 70, work);
      expect(output.error).toEqual({
        code: "OPERATION_FAILED",
        cause: "ERR_MODULE_NOT_FOUND",
      });
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  });

  it.skipIf(process.platform === "win32")(
    "keeps a delivered file name inside one JSON string, so it cannot start a log line",
    async () => {
      await delivery("r2", async (dir) => {
        const name = "old\n::error::findings.csv";
        await writeFile(join(dir, name), "unlisted\n");
        const run = await runExample(args("r2", dir));
        const output = blocked(run, 1, dir);
        expect(output.folder.unexpected).toEqual([name]);
        expect(run.stderr).toBe("");
        expect(
          run.stdout.split("\n").filter((line) => line.trimStart().startsWith("::")),
        ).toEqual([]);
      });
    },
  );
});

describe("dataset recipient example: trust boundaries", () => {
  it("the two synthetic releases differ in every file and both score seven of eight", async () => {
    for (const name of ["report.txt", "findings.csv", "scope.json"]) {
      const [one, two] = await Promise.all([
        readFile(join(filesOf("r1"), name)),
        readFile(join(filesOf("r2"), name)),
      ]);
      expect(one.equals(two)).toBe(false);
    }
    for (const [release, open] of [
      ["r1", "T04"],
      ["r2", "T08"],
    ] as const) {
      const rows = (await readFile(join(filesOf(release), "findings.csv"), "utf8"))
        .trim()
        .split("\n")
        .slice(1);
      expect(rows.filter((row) => row.endsWith(",closed"))).toHaveLength(7);
      expect(rows.filter((row) => row.endsWith(",open"))).toEqual([
        expect.stringMatching(new RegExp(`^${open},`)),
      ]);
    }
  });

  it("blocks a symbolic link and an unexpected directory without reading them", async () => {
    await delivery("r2", async (dir) => {
      await rm(join(dir, "scope.json"));
      await symlink(join(filesOf("r2"), "scope.json"), join(dir, "scope.json"));
      await cp(filesOf("r1"), join(dir, "archive"), { recursive: true });
      const { summary, files } = await receive({
        reference: await reference("r2"),
        bundle: await bundle("r2"),
        deliveryDir: dir,
      });
      expect(summary.outcome).toBe("deny");
      expect(summary.folder).toMatchObject({
        decision: "deny",
        missing: ["scope.json"],
        unexpected: ["archive/"],
        unsupported: ["scope.json"],
      });
      expect(files).toBeNull();
    });
  });

  it("admits an expected file whose valid name contains a literal U+FFFD", async () => {
    await noteRelease(async (input) => {
      const { summary, files } = await receive(input);
      expect(summary.outcome).toBe("allow");
      expect(summary.verifier.decision).toBe("allow");
      expect(summary.folder).toMatchObject({
        decision: "allow",
        missing: [],
        unexpected: [],
        unsupported: [],
        truncated: false,
      });
      expect([...files.keys()].sort()).toEqual([
        "findings.csv",
        "report.txt",
        "scope.json",
        NOTE,
      ]);
      expect(Buffer.from(files.get(NOTE)).toString("utf8")).toBe(
        "expected synthetic note\n",
      );
    });
  });

  it.skipIf(!rawByteNames)(
    "blocks an extra entry whose non-UTF-8 name decodes to an expected name",
    async () => {
      await noteRelease(async (input) => {
        await withRawByteEntry(input.deliveryDir, async () => {
          // Two distinct physical entries: the expected name and the raw-byte one.
          const names = (
            await readdir(input.deliveryDir, { encoding: "buffer" })
          ).map((name) => name.toString("hex"));
          expect(names).toHaveLength(5);
          expect(names).toContain("efbfbd2e747874");
          expect(names).toContain("ff2e747874");

          const { summary, files } = await receive(input);
          // Every listed file still verifies; the folder holds one entry too many.
          expect(summary.verifier.decision).toBe("allow");
          expect(summary.folder).toMatchObject({
            decision: "deny",
            missing: [],
            unexpected: [],
            truncated: false,
          });
          expect(summary.folder.unsupported).toHaveLength(1);
          expect(summary.folder.unsupported[0]).toContain("ff2e747874");
          expect(summary.outcome).toBe("deny");
          expect(files).toBeNull();
        });
      });
    },
  );

  it("rejects a reference that would let the delivery set its own acceptance terms", async () => {
    await delivery("r2", async (dir) => {
      const attempt = async (edit: (trusted: any) => void) => {
        const trusted = await reference("r2");
        edit(trusted);
        return example.receiveDataset(sdk, {
          reference: trusted,
          bundle: await bundle("r2"),
          deliveryDir: dir,
        });
      };
      for (const edit of [
        (t: any) => {
          t.intent.expected = [];
        },
        (t: any) => {
          t.policy.required_checks = ["dataset.source_binding"];
        },
        (t: any) => {
          delete t.inventory;
        },
        (t: any) => {
          t.inventory = ["../outside.txt"];
        },
      ]) {
        await expect(attempt(edit)).rejects.toBeInstanceOf(
          example.RecipientInputError,
        );
      }
    });
  });
});
