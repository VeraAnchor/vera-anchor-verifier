/**
 * Optional portable-report record of whether a Dataset source rebuild used the
 * reconstruction context Core stores for the dataset version (the rebuild rules
 * recorded when the version was created). The report keeps only a canonical digest
 * of the context used, never the rule values. Core's stored context is a Core
 * claim: it is not committed on the ledger, so the record says so.
 */
import { sha3_512Hex } from "../crypto/sha3.js";
import { domainTextBytes, utf8Length } from "../internal/bytesV1.js";

export const DATASET_RECONSTRUCTION_CONTEXT_VERSION = 1;
const DOMAIN = "va:dataset-reconstruction-context:v1";
const MAX_ITEMS = 256;
const MAX_GLOB = 256;
const MAX_SUFFIX = 32;
const MAX_LABEL = 64;
const MAX_TOTAL_BYTES = 16 * 1024;
const DIGEST = /^[0-9a-f]{128}$/;
const KEYS = [
  "context_version",
  "version_label",
  "redact_paths",
  "follow_symlinks",
  "include_globs",
  "exclude_globs",
  "allowed_suffixes",
];
const BLOCK_KEYS = [
  "stored_context_used",
  "trust",
  "context_version",
  "context_sha3_512",
];

/** The stored context as Core's read model returns it; null list = not given, distinct from []. */
export type DatasetReconstructionContextV1 = Readonly<{
  context_version: typeof DATASET_RECONSTRUCTION_CONTEXT_VERSION;
  version_label: string | null;
  redact_paths: boolean;
  follow_symlinks: boolean;
  include_globs: readonly string[] | null;
  exclude_globs: readonly string[] | null;
  allowed_suffixes: readonly string[] | null;
}>;

/** Builder input: whether the rebuild used the stored context, and the context it used. */
export type DatasetReconstructionContextUseV1 =
  | Readonly<{
      stored_context_used: true;
      context: DatasetReconstructionContextV1;
    }>
  | Readonly<{ stored_context_used: false }>;

/** The block recorded under `context.reconstruction_context`. */
export type PortableDatasetReconstructionContextV1 = Readonly<{
  stored_context_used: boolean;
  trust: Readonly<{
    source: "core_stored";
    ledger_authenticated: false;
  }> | null;
  context_version: typeof DATASET_RECONSTRUCTION_CONTEXT_VERSION | null;
  context_sha3_512: string | null;
}>;

function invalid(): never {
  throw new TypeError("Invalid Dataset reconstruction context");
}

function record(
  value: unknown,
  keys: readonly string[],
): Readonly<Record<string, unknown>> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) invalid();
  const row = value as Readonly<Record<string, unknown>>;
  const actual = Object.keys(row);
  if (
    actual.length !== keys.length ||
    !keys.every((key) => Object.hasOwn(row, key))
  )
    invalid();
  return row;
}

/** Normalized text only (as Core stores it): trimmed, no control characters, well-formed UTF-16. */
function item(value: unknown, max: number): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > max ||
    value.trim() !== value ||
    /[\u0000-\u001f\u007f-\u009f]/u.test(value) ||
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(
      value,
    )
  )
    invalid();
  return value;
}

function list(value: unknown, max: number, suffix: boolean): string[] | null {
  if (value === null) return null;
  if (!Array.isArray(value) || value.length > MAX_ITEMS) invalid();
  return Array.from({ length: value.length }, (_, i) => {
    if (!Object.hasOwn(value, i)) invalid();
    const text = item(value[i], max);
    // Core stores suffixes lowercased; case is not re-checked here, so both SDKs agree on any text.
    if (suffix && (!text.startsWith(".") || text.length < 2)) invalid();
    return text;
  });
}

function canonical(value: unknown): string {
  const row = record(value, KEYS);
  if (
    row.context_version !== DATASET_RECONSTRUCTION_CONTEXT_VERSION ||
    typeof row.redact_paths !== "boolean" ||
    typeof row.follow_symlinks !== "boolean"
  )
    invalid();
  const label =
    row.version_label === null ? null : item(row.version_label, MAX_LABEL);
  const include = list(row.include_globs, MAX_GLOB, false);
  const exclude = list(row.exclude_globs, MAX_GLOB, false);
  const suffixes = list(row.allowed_suffixes, MAX_SUFFIX, true);
  const total = [
    label,
    ...(include ?? []),
    ...(exclude ?? []),
    ...(suffixes ?? []),
  ].reduce((sum, text) => sum + (text === null ? 0 : utf8Length(text)), 0);
  if (total > MAX_TOTAL_BYTES) invalid();
  // Keys in code-unit order; lists keep their order; null (not given) stays distinct from [].
  return JSON.stringify({
    allowed_suffixes: suffixes,
    context_version: DATASET_RECONSTRUCTION_CONTEXT_VERSION,
    exclude_globs: exclude,
    follow_symlinks: row.follow_symlinks,
    include_globs: include,
    redact_paths: row.redact_paths,
    version_label: label,
  });
}

/** Domain-separated SHA3-512 over the canonical context (sorted keys, lists in order). */
export function computeDatasetReconstructionContextDigestV1(
  context: DatasetReconstructionContextV1,
): string {
  return sha3_512Hex(domainTextBytes(DOMAIN, canonical(context)));
}

/** @internal Builder: the portable block for a caller-supplied use record. */
export function portableDatasetReconstructionContextV1(
  value: DatasetReconstructionContextUseV1,
): PortableDatasetReconstructionContextV1 {
  const row = record(
    value,
    value &&
      typeof value === "object" &&
      (value as { stored_context_used?: unknown }).stored_context_used === true
      ? ["stored_context_used", "context"]
      : ["stored_context_used"],
  );
  if (row.stored_context_used === false) {
    return Object.freeze({
      stored_context_used: false,
      trust: null,
      context_version: null,
      context_sha3_512: null,
    });
  }
  if (row.stored_context_used !== true) invalid();
  return Object.freeze({
    stored_context_used: true,
    trust: Object.freeze({
      source: "core_stored" as const,
      ledger_authenticated: false as const,
    }),
    context_version: DATASET_RECONSTRUCTION_CONTEXT_VERSION,
    context_sha3_512: computeDatasetReconstructionContextDigestV1(
      row.context as DatasetReconstructionContextV1,
    ),
  });
}

/** @internal Validator: a saved block is exactly one of the two shapes the builder emits. */
export function checkPortableDatasetReconstructionContextV1(
  value: unknown,
): void {
  const row = record(value, BLOCK_KEYS);
  if (row.stored_context_used === false) {
    if (
      row.trust !== null ||
      row.context_version !== null ||
      row.context_sha3_512 !== null
    )
      invalid();
    return;
  }
  if (row.stored_context_used !== true) invalid();
  const trust = record(row.trust, ["source", "ledger_authenticated"]);
  if (
    trust.source !== "core_stored" ||
    trust.ledger_authenticated !== false ||
    row.context_version !== DATASET_RECONSTRUCTION_CONTEXT_VERSION ||
    typeof row.context_sha3_512 !== "string" ||
    !DIGEST.test(row.context_sha3_512)
  )
    invalid();
}
