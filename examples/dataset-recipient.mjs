// Recipient check for a delivered Dataset folder. See docs/dataset-recipient.md.
//
// Two separate questions are answered and reported separately:
//   verifier: do the files the recipient expects match the bundle, and is the
//             bundle the release the recipient expects? (existing SDK checks)
//   folder:   does the delivery folder hold exactly the expected files and
//             nothing else? (this example; the SDK does not list folders)
// The folder is admitted only when both hold. Admitted bytes are the same
// in-memory bytes the verifier hashed; nothing is re-read from disk.
import { constants } from "node:fs";
import { lstat, open, readdir } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const REQUIRED_CHECKS = [
  "dataset.source_binding",
  "dataset.bundle_consistency",
  "intent.subject",
  "intent.commitment.bundle_digest",
];
const MAX_JSON_BYTES = 2 * 1024 * 1024;
const MAX_FILE_BYTES = 64 * 1024 * 1024;
const MAX_INVENTORY = 256;
const MAX_FOLDER_ENTRIES = 1024;
const MAX_REPORTED = 20;
const NO_FOLLOW = constants.O_NOFOLLOW ?? 0;
// Strict and BOM-preserving, so two different raw entry names never decode alike.
const ENTRY_NAME = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export class RecipientInputError extends Error {}

function plainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function inventoryPath(value) {
  const bad =
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 1024 ||
    value.includes("\\") ||
    value.startsWith("/") ||
    /^[a-zA-Z]:/.test(value) ||
    [...value].some((char) => char < " " || char === "\u007f") ||
    value.split("/").some((part) => !part || part === "." || part === "..");
  if (bad) {
    throw new RecipientInputError(
      "Inventory paths must be plain relative POSIX paths",
    );
  }
  return value;
}

/** The reference is the recipient's own record. It must not come from the delivery. */
function checkedReference(reference) {
  if (
    !plainObject(reference) ||
    !plainObject(reference.intent) ||
    !plainObject(reference.intent.subject) ||
    !plainObject(reference.policy) ||
    !plainObject(reference.policy.subject)
  ) {
    throw new RecipientInputError(
      "Reference needs intent, policy and inventory",
    );
  }
  const { intent, policy, inventory } = reference;
  if (
    intent.subject.kind !== "dataset" ||
    policy.subject.kind !== "dataset" ||
    policy.subject.id !== intent.subject.id
  ) {
    throw new RecipientInputError(
      "Reference intent and policy must name the same dataset subject",
    );
  }
  if (
    !Array.isArray(intent.expected) ||
    !intent.expected.some((entry) => entry?.key === "bundle_digest")
  ) {
    throw new RecipientInputError(
      "Reference intent must carry the expected bundle_digest",
    );
  }
  if (
    !Array.isArray(policy.required_checks) ||
    REQUIRED_CHECKS.some((check) => !policy.required_checks.includes(check))
  ) {
    throw new RecipientInputError(
      `Reference policy must require: ${REQUIRED_CHECKS.join(", ")}`,
    );
  }
  if (
    !Array.isArray(inventory) ||
    inventory.length < 1 ||
    inventory.length > MAX_INVENTORY ||
    new Set(inventory).size !== inventory.length
  ) {
    throw new RecipientInputError(
      "Reference inventory must be a bounded list of unique paths",
    );
  }
  return { intent, policy, inventory: inventory.map(inventoryPath).sort() };
}

/** List the folder without following links. Only names are read here, never content. */
async function scanFolder(root, inventory) {
  const rootStat = await lstat(root);
  if (!rootStat.isDirectory()) {
    throw new RecipientInputError("Delivery folder must be a real directory");
  }
  const expected = new Set(inventory);
  const expectedDirs = new Set();
  for (const path of inventory) {
    const parts = path.split("/");
    for (let depth = 1; depth < parts.length; depth++) {
      expectedDirs.add(parts.slice(0, depth).join("/"));
    }
  }
  const scan = {
    present: [],
    unexpected: [],
    unsupported: [],
    truncated: false,
  };
  let seen = 0;
  async function walk(dir, prefix) {
    // Names are taken as raw bytes: the default decoding replaces invalid UTF-8
    // with U+FFFD, which can make an extra entry look like an expected one.
    const entries = await readdir(dir, {
      withFileTypes: true,
      encoding: "buffer",
    });
    for (const entry of entries) {
      if (++seen > MAX_FOLDER_ENTRIES) {
        scan.truncated = true;
        return;
      }
      let name;
      try {
        name = ENTRY_NAME.decode(entry.name);
      } catch {
        // Never matched against the inventory and never opened or descended into.
        scan.unsupported.push(
          `${prefix}(name is not UTF-8, hex ${entry.name.toString("hex")})`,
        );
        continue;
      }
      const relative = prefix + name;
      if (entry.isDirectory()) {
        if (expectedDirs.has(relative)) {
          await walk(join(dir, name), `${relative}/`);
        } else {
          // Not descended into: nothing under an unexpected directory is read.
          scan.unexpected.push(`${relative}/`);
        }
      } else if (!entry.isFile()) {
        scan.unsupported.push(relative);
      } else if (expected.has(relative)) {
        scan.present.push(relative);
      } else {
        scan.unexpected.push(relative);
      }
    }
  }
  await walk(root, "");
  return scan;
}

/** Read one expected file once. A file that vanished or became a link reads as absent. */
async function readExpected(root, path) {
  let handle;
  try {
    handle = await open(
      join(root, ...path.split("/")),
      constants.O_RDONLY | NO_FOLLOW,
    );
  } catch (error) {
    if (["ENOENT", "ELOOP", "ENOTDIR"].includes(error?.code)) return null;
    throw error;
  }
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) return null;
    if (stat.size > MAX_FILE_BYTES) {
      throw new RecipientInputError("Expected file exceeds the example limit");
    }
    return new Uint8Array(await handle.readFile());
  } finally {
    await handle.close();
  }
}

/** Diagnostic only: which expected files differ from the (untrusted) bundle. */
async function differingFiles(sdk, bundle, files) {
  const paths = [...files.keys()].sort();
  const result = await sdk.verifyDatasetV1Sources({
    bundle,
    files: paths.map((path) => ({ path_rel: path, source: [files.get(path)] })),
  });
  const fields = new Map();
  for (const { field } of result.mismatches) {
    const match = /^files\[(\d+)\]\.(\w+)$/.exec(field);
    if (!match) continue;
    const index = Number(match[1]);
    fields.set(index, [...(fields.get(index) ?? []), match[2]]);
  }
  return paths.filter((_, index) => {
    const found = fields.get(index) ?? [];
    // A path mismatch means the lists are not aligned, so no file can be blamed.
    return (
      found.includes("sha3_512") &&
      !found.includes("path_rel") &&
      !found.includes("path_hash")
    );
  });
}

function limited(names) {
  return names.slice().sort().slice(0, MAX_REPORTED);
}

/**
 * sdk: the verifier package (`import * as sdk from "@veraanchor/verifier"`).
 * reference: recipient-held { intent, policy, inventory }.
 * bundle: the candidate bundle JSON that arrived with the delivery (untrusted).
 * deliveryDir: the folder that holds the delivered files.
 *
 * Returns { summary, files }. `files` is a Map of path to verified bytes when the
 * outcome is "allow", and null otherwise.
 */
export async function receiveDataset(sdk, { reference, bundle, deliveryDir }) {
  const { intent, policy, inventory } = checkedReference(reference);
  const root = resolve(deliveryDir);
  const scan = await scanFolder(root, inventory);

  const files = new Map();
  for (const path of scan.present) {
    const bytes = await readExpected(root, path);
    if (bytes !== null) files.set(path, bytes);
  }
  const missing = inventory.filter((path) => !files.has(path));

  const workflow = await sdk.verifyDatasetWithPolicyV1(
    {
      bundle,
      intent,
      files: [...files].map(([path, bytes]) => ({
        path_rel: path,
        source: [bytes],
      })),
    },
    policy,
  );
  const verifierDecision = workflow.policy.decision;
  const folderComplete =
    missing.length === 0 &&
    scan.unexpected.length === 0 &&
    scan.unsupported.length === 0 &&
    !scan.truncated;
  const outcome = folderComplete ? verifierDecision : "deny";

  const summary = {
    outcome,
    verifier: {
      scope: "files listed in the recipient inventory",
      decision: verifierDecision,
      reason_codes: [...workflow.policy.reason_codes],
      findings: workflow.report.core.findings
        .filter((finding) => finding.outcome !== "pass")
        .map(({ check_id, outcome: result, reason_code }) => ({
          check_id,
          outcome: result,
          reason_code,
        })),
      differs_from_bundle:
        verifierDecision === "allow" || missing.length > 0
          ? []
          : limited(await differingFiles(sdk, bundle, files)),
    },
    folder: {
      scope: "every entry in the delivery folder",
      decision: folderComplete ? "allow" : "deny",
      missing: limited(missing),
      unexpected: limited(scan.unexpected),
      unsupported: limited(scan.unsupported),
      truncated: scan.truncated,
    },
  };
  return Object.freeze({
    summary,
    files: outcome === "allow" ? files : null,
  });
}

/** Sample consumer for the synthetic assessment. It only ever sees admitted bytes. */
export function summarizeAssessment(files) {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const text = (path) => decoder.decode(files.get(path));
  const scope = JSON.parse(text("scope.json"));
  const rows = text("findings.csv").trim().split("\n").slice(1);
  const open = rows
    .map((row) => row.split(","))
    .filter((cells) => cells.at(-1) === "open")
    .map((cells) => cells[0]);
  return {
    release: scope.release,
    tests: rows.length,
    closed: rows.length - open.length,
    open,
  };
}

async function readJson(path) {
  const handle = await open(resolve(path), constants.O_RDONLY | NO_FOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > MAX_JSON_BYTES) {
      throw new RecipientInputError("JSON input must be a bounded file");
    }
    const text = new TextDecoder("utf-8", { fatal: true }).decode(
      await handle.readFile(),
    );
    return JSON.parse(text);
  } finally {
    await handle.close();
  }
}

async function main(argv) {
  const [referencePath, bundlePath, deliveryDir] = argv;
  if (argv.length !== 3) {
    console.error(
      "Usage: node examples/dataset-recipient.mjs " +
        "<trusted-reference.json> <bundle.json> <delivery-folder>",
    );
    return 64;
  }
  try {
    const sdk = await import("@veraanchor/verifier");
    const { summary, files } = await receiveDataset(sdk, {
      reference: await readJson(referencePath),
      bundle: await readJson(bundlePath),
      deliveryDir,
    });
    const consumed = files === null ? null : summarizeAssessment(files);
    console.log(JSON.stringify({ ...summary, consumed }, null, 2));
    if (summary.outcome === "allow") return 0;
    return summary.outcome === "review" ? 2 : 1;
  } catch (error) {
    // Same split as the CLI: 64 for unusable input, 70 for an operational failure.
    // File-system messages are not echoed because they carry absolute paths.
    const badInput =
      error instanceof RecipientInputError ||
      error instanceof TypeError ||
      error instanceof SyntaxError ||
      error instanceof RangeError;
    const detail =
      error instanceof RecipientInputError
        ? { code: "INPUT_INVALID", message: error.message }
        : badInput
          ? { code: "INPUT_INVALID" }
          : { code: "OPERATION_FAILED", cause: error?.code ?? null };
    console.log(JSON.stringify({ outcome: "error", error: detail }, null, 2));
    return badInput ? 64 : 70;
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  process.exitCode = await main(process.argv.slice(2));
}
