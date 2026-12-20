import { AuthProviderContractErrorV1, resolveCoreAuthorizationV1 } from "../auth/authProviderV1.js";
import type { HederaNetwork } from "../contracts/verification.js";
import { utf8Length } from "../internal/bytesV1.js";
import {
  bounds,
  type CoreAuthorizedV1Config,
  coreOrigin,
  HEDERA_TRANSACTION_ID,
  httpFailure,
  readJsonBounded,
} from "./coreAuthorizedV1.js";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const YMD = /^\d{4}-\d{2}-\d{2}$/;
const HASH = /^[0-9a-f]{128}$/i;
const MAX_TEXT = 512;

export type AuthorizedAnchorRequestV1Request = Readonly<{
  network: HederaNetwork;
  /** Lowercase anchor request UUID. */
  id: string;
  /** YYYY-MM-DD */
  proof_date: string;
}>;

/**
 * Core's stored anchor request. `payload_json` is the payload Core committed to (for an
 * Ingest anchor, the committed receipt); it is untrusted input and never copied into a report.
 */
export type AuthorizedAnchorRequestV1 = Readonly<{
  id: string;
  proof_date: string;
  hedera_network: HederaNetwork;
  domain: string;
  anchor_kind: string;
  payload_type: string | null;
  payload_hash: string | null;
  payload_bytes: number | null;
  anchor_hash: string;
  leaf_id: string | null;
  leaf_hash: string | null;
  hcs_topic_id: string | null;
  hcs_transaction_id: string | null;
  hcs_message_id: string | null;
  payload_json_present: boolean;
  payload_json: unknown;
}>;

export type AuthorizedAnchorRequestV1Result = Readonly<{
  status: "resolved" | "unauthorized" | "forbidden" | "not_found" | "rate_limited" | "unavailable" | "invalid";
  reason_code: string | null;
  anchor_request: AuthorizedAnchorRequestV1 | null;
}>;

class AnchorReadFailure extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

function fail(): never {
  throw new AnchorReadFailure("CORE_ANCHOR_REQUEST_RESPONSE_INVALID");
}

function record(value: unknown): Readonly<Record<string, unknown>> {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail();
  return value as Readonly<Record<string, unknown>>;
}

function text(value: unknown, max = MAX_TEXT): string {
  if (typeof value !== "string" || value.length === 0 || value.length > max || value.trim() !== value ||
    /[\u0000-\u001f\u007f]/.test(value)) fail();
  return value;
}

function nullableText(value: unknown, max = MAX_TEXT): string | null {
  return value === null || value === undefined ? null : text(value, max);
}

function nullableHash(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const digest = text(value, 128);
  if (!HASH.test(digest)) fail();
  return digest.toLowerCase();
}

/** Core may render a DATE column as YYYY-MM-DD or as midnight UTC; anything else is rejected. */
function proofDate(value: unknown): string {
  const raw = text(value, 64);
  if (YMD.test(raw)) return raw;
  if (/^\d{4}-\d{2}-\d{2}T00:00:00(\.000)?Z$/.test(raw)) return raw.slice(0, 10);
  return fail();
}

/** Well-formed rows that contradict the requested record. Every other failure leaves the evidence unavailable. */
const CONTRADICTION_CODES: ReadonlySet<string> = new Set([
  "CORE_ANCHOR_REQUEST_LOCATOR_MISMATCH",
  "CORE_ANCHOR_REQUEST_NETWORK_MISMATCH",
]);

/** Body-read codes of the shared Core reader, renamed for this resolver. */
const READ_CODES: Readonly<Record<string, string>> = Object.freeze({
  CORE_AUTHORIZED_RESPONSE_NOT_JSON: "CORE_ANCHOR_REQUEST_RESPONSE_NOT_JSON",
  CORE_AUTHORIZED_RESPONSE_EMPTY: "CORE_ANCHOR_REQUEST_RESPONSE_EMPTY",
  CORE_AUTHORIZED_RESPONSE_UNPARSEABLE: "CORE_ANCHOR_REQUEST_RESPONSE_UNPARSEABLE",
  CORE_AUTHORIZED_REQUEST_TIMEOUT: "CORE_ANCHOR_REQUEST_TIMEOUT",
  CORE_AUTHORIZED_REQUEST_UNAVAILABLE: "CORE_ANCHOR_REQUEST_UNAVAILABLE",
});

function absent(value: unknown): boolean {
  return value === null || value === undefined;
}

function validate(body: unknown, request: AuthorizedAnchorRequestV1Request): AuthorizedAnchorRequestV1 {
  const outer = record(body);
  if (outer.ok !== true) fail();
  const row = record(outer.result);
  // Core withholds these from a reader who may not see the row: the evidence is unavailable.
  if (absent(row.id) || absent(row.anchor_hash)) {
    throw new AnchorReadFailure("CORE_ANCHOR_REQUEST_EVIDENCE_WITHHELD");
  }
  const id = text(row.id, 64).toLowerCase();
  const date = proofDate(row.proof_date);
  if (row.hedera_network !== "mainnet" && row.hedera_network !== "testnet") fail();
  const anchorHash = nullableHash(row.anchor_hash);
  if (anchorHash === null) fail();
  const bytes = row.payload_bytes;
  if (bytes !== null && bytes !== undefined && (!Number.isSafeInteger(bytes) || (bytes as number) < 0)) fail();
  const transactionId = nullableText(row.hcs_transaction_id, 256);
  if (transactionId !== null && !HEDERA_TRANSACTION_ID.test(transactionId)) fail();
  // The authorized HCS read bounds a message id at 256 UTF-8 bytes.
  const messageId = nullableText(row.hcs_message_id, 256);
  if (messageId !== null && utf8Length(messageId) > 256) fail();
  const validated = Object.freeze({
    id,
    proof_date: request.proof_date,
    hedera_network: request.network,
    domain: text(row.domain, 256),
    anchor_kind: text(row.anchor_kind, 32),
    payload_type: nullableText(row.payload_type, 64),
    payload_hash: nullableHash(row.payload_hash),
    payload_bytes: bytes === null || bytes === undefined ? null : Number(bytes),
    anchor_hash: anchorHash,
    leaf_id: nullableText(row.leaf_id, 64),
    leaf_hash: nullableHash(row.leaf_hash),
    hcs_topic_id: nullableText(row.hcs_topic_id, 64),
    hcs_transaction_id: transactionId,
    hcs_message_id: messageId,
    payload_json_present: Object.hasOwn(row, "payload_json") && row.payload_json !== null,
    payload_json: Object.hasOwn(row, "payload_json") ? row.payload_json : null,
  });
  // Compared only after the whole row is known to be well-formed.
  if (id !== request.id || date !== request.proof_date) {
    throw new AnchorReadFailure("CORE_ANCHOR_REQUEST_LOCATOR_MISMATCH");
  }
  if (row.hedera_network !== request.network) throw new AnchorReadFailure("CORE_ANCHOR_REQUEST_NETWORK_MISMATCH");
  return validated;
}

function failure(status: AuthorizedAnchorRequestV1Result["status"], reason_code: string): AuthorizedAnchorRequestV1Result {
  return Object.freeze({ status, reason_code, anchor_request: null });
}

/**
 * Reads one Merkle anchor request (GET /v1/merkle/anchor/requests/<id>) with caller
 * authorization. Core is an evidence provider here; nothing it returns is trusted as a verdict.
 */
export async function resolveAuthorizedAnchorRequestV1(
  config: CoreAuthorizedV1Config,
  request: AuthorizedAnchorRequestV1Request,
): Promise<AuthorizedAnchorRequestV1Result> {
  if (!config || !config.auth_provider) throw new TypeError("Authorized Core resolver requires auth_provider");
  if (!request || (request.network !== "mainnet" && request.network !== "testnet") ||
    typeof request.id !== "string" || !UUID.test(request.id) ||
    typeof request.proof_date !== "string" || !YMD.test(request.proof_date)) {
    throw new TypeError("Anchor request read requires network, lowercase UUID and YYYY-MM-DD proof date");
  }
  const origin = coreOrigin(config.base_url);
  const { timeout, budget } = bounds(config);
  const path = `/v1/merkle/anchor/requests/${request.id}` as const;
  let authorization: string;
  try {
    authorization = (await resolveCoreAuthorizationV1(config.auth_provider,
      Object.freeze({ origin, path, method: "GET" as const, network: request.network }))).authorization;
  } catch (error) {
    if (error instanceof AuthProviderContractErrorV1) throw error;
    return failure("unavailable", "AUTH_PROVIDER_UNAVAILABLE");
  }
  const url = new URL(path, origin);
  url.searchParams.set("proof_date", request.proof_date);
  url.searchParams.set("hedera_network", request.network);
  let response: Response;
  try {
    response = await (config.fetch_impl ?? fetch)(url.toString(), {
      method: "GET",
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
      headers: { Accept: "application/json", Authorization: authorization },
      signal: AbortSignal.timeout(timeout),
    });
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    return failure("unavailable", name === "AbortError" || name === "TimeoutError"
      ? "CORE_ANCHOR_REQUEST_TIMEOUT" : "CORE_ANCHOR_REQUEST_UNAVAILABLE");
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    const mapped = httpFailure(response.status);
    // Core rejected the read: not evidence about the record.
    return failure(mapped.status, mapped.status === "not_found" ? "CORE_ANCHOR_REQUEST_NOT_FOUND" : mapped.reason_code as string);
  }
  try {
    const parsed = await readJsonBounded(response, budget);
    return Object.freeze({ status: "resolved" as const, reason_code: null, anchor_request: validate(parsed, request) });
  } catch (error) {
    const raw = (error as { code?: unknown })?.code;
    const code = typeof raw === "string" ? READ_CODES[raw] ?? raw : "CORE_ANCHOR_REQUEST_RESPONSE_INVALID";
    return failure(CONTRADICTION_CODES.has(code) ? "invalid" : "unavailable", code);
  }
}
