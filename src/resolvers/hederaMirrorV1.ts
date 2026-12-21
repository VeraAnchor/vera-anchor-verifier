import type {
  HederaNetwork,
  VerificationObservation,
  VerificationSubject,
} from "../contracts/verification.js";
import {
  base64ToBytes,
  bytesToBase64,
  compareBytes,
} from "../internal/bytesV1.js";
import { observeMirrorMessageV1 } from "../triangulation/messageObservationV1.js";
import type { ExplorerPublicationV1 } from "./explorerPublicV1.js";

const DEFAULT_MIRROR = Object.freeze({
  mainnet: "https://mainnet-public.mirrornode.hedera.com/api/v1",
  testnet: "https://testnet.mirrornode.hedera.com/api/v1",
});
const DEFAULT_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const MAX_LOGICAL_BYTES = 1024 * 1024;
const MAX_CHUNKS = 100;
const TOPIC = /^0\.0\.[1-9][0-9]*$/;
const TX = /^(0\.0\.\d+)[@-](\d{1,12})[.\-](\d{1,9})$/;
const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const CONSENSUS = /^\d{1,12}\.\d{1,9}$/;

type Json = Readonly<Record<string, unknown>>;

export type HederaMirrorV1Config = Readonly<{
  /** Trusted caller configuration, never loaded from an evidence package. */
  base_urls?: Readonly<Partial<Record<HederaNetwork, string>>>;
  fetch_impl?: typeof fetch;
  timeout_ms?: number;
  max_response_bytes?: number;
}>;

export type HederaMessageLocatorV1 = Readonly<{
  hedera_network: HederaNetwork;
  topic_id: string;
  sequence_number: number;
  transaction_id?: string | null;
}>;

export type HederaMessageObservationV1 = Readonly<{
  status: "resolved" | "unavailable" | "invalid" | "conflict";
  reason_code: string | null;
  /** Digest recomputed over independently retrieved, fully reassembled HCS bytes. */
  observation: VerificationObservation | null;
}>;

export type HederaPublicationObservationV1 = HederaMessageObservationV1;

type TopicRow = Readonly<{
  topic_id: string;
  sequence_number: number;
  consensus_timestamp: string;
  bytes: Uint8Array;
  chunk_group: string | null;
  chunk_number: number | null;
  chunk_total: number | null;
}>;

class MirrorReadFailure extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}
/** Well-formed Mirror data that contradicts the requested evidence scope. */
class MirrorContradiction extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

function object(value: unknown): Json {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
  return value as Json;
}
function requiredString(value: unknown, max = 256): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > max ||
    value.trim() !== value
  ) {
    throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
  }
  return value;
}
function positiveInteger(value: unknown): number {
  if (
    (typeof value !== "number" && typeof value !== "string") ||
    value === "" ||
    !Number.isSafeInteger(Number(value)) ||
    Number(value) < 1
  ) {
    throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
  }
  return Number(value);
}
function transactionId(value: string): string {
  const match = TX.exec(value);
  if (!match) throw new TypeError("Invalid Hedera transaction identifier");
  return `${match[1]}@${match[2]}.${match[3]!.padStart(9, "0")}`;
}
function initialTransactionId(value: unknown): string | null {
  if (typeof value === "string") {
    try {
      return transactionId(value);
    } catch {
      return null;
    }
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const raw = value as Json;
  const direct = raw.transaction_id ?? raw.transactionId ?? raw.transactionID;
  if (typeof direct === "string") return initialTransactionId(direct);
  const account = raw.account_id ?? raw.accountId;
  const start =
    raw.transaction_valid_start ??
    raw.transactionValidStart ??
    raw.valid_start_timestamp;
  if (typeof account !== "string" || !/^0\.0\.\d+$/.test(account)) return null;
  let stamp: string | null = typeof start === "string" ? start : null;
  if (start && typeof start === "object" && !Array.isArray(start)) {
    const parts = start as Json;
    if (
      (typeof parts.seconds === "number" ||
        typeof parts.seconds === "string") &&
      (typeof parts.nanos === "number" || typeof parts.nanos === "string")
    ) {
      stamp = `${parts.seconds}.${String(parts.nanos).padStart(9, "0")}`;
    }
  }
  if (!stamp) return null;
  try {
    const id = transactionId(`${account}@${stamp}`);
    const nonce = raw.nonce == null ? 0 : Number(raw.nonce);
    if (!Number.isSafeInteger(nonce) || nonce < 0) return null;
    return `${id}#${nonce}#${raw.scheduled === true ? "scheduled" : "direct"}`;
  } catch {
    return null;
  }
}
/** Validate one Mirror topic row; `topic` null validates without comparing scope. */
function topicRow(value: unknown, topic: string | null, sequence?: number): TopicRow {
  const row = object(value);
  if (typeof row.topic_id !== "string" || !TOPIC.test(row.topic_id))
    throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
  const n = positiveInteger(row.sequence_number);
  const timestamp = requiredString(row.consensus_timestamp, 64);
  if (!CONSENSUS.test(timestamp))
    throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
  const encoded = requiredString(row.message, MAX_RESPONSE_BYTES * 2);
  if (!B64.test(encoded))
    throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
  const bytes = base64ToBytes(encoded);
  if (
    bytesToBase64(bytes) !== encoded ||
    bytes.byteLength > MAX_LOGICAL_BYTES
  ) {
    throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
  }
  let chunked: {
    chunk_group: string;
    chunk_number: number;
    chunk_total: number;
  } | null = null;
  if (row.chunk_info != null) {
    const chunk = object(row.chunk_info);
    const number = positiveInteger(chunk.number);
    const total = positiveInteger(chunk.total);
    const group = initialTransactionId(
      chunk.initial_transaction_id ?? chunk.initialTransactionId,
    );
    if (!group || total > MAX_CHUNKS || number > total)
      throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
    chunked = { chunk_group: group, chunk_number: number, chunk_total: total };
  }
  // Scope is compared only once the row is otherwise well formed: a malformed row is
  // unavailable, a well-formed row for another topic or sequence contradicts the locator.
  if (
    topic !== null &&
    (row.topic_id !== topic || (sequence !== undefined && n !== sequence))
  ) {
    throw new MirrorContradiction("MIRROR_MESSAGE_SCOPE_MISMATCH");
  }
  return {
    topic_id: row.topic_id,
    sequence_number: n,
    consensus_timestamp: timestamp,
    bytes,
    ...(chunked ?? {
      chunk_group: null,
      chunk_number: null,
      chunk_total: null,
    }),
  };
}
function mirrorBase(
  config: HederaMirrorV1Config,
  network: HederaNetwork,
): string {
  const raw = config.base_urls?.[network] ?? DEFAULT_MIRROR[network];
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new TypeError("Invalid Mirror base URL");
  }
  if (
    (parsed.protocol !== "https:" &&
      !(
        parsed.protocol === "http:" &&
        (parsed.hostname === "localhost" ||
          parsed.hostname === "127.0.0.1" ||
          parsed.hostname === "[::1]")
      )) ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    !parsed.pathname.endsWith("/api/v1")
  ) {
    throw new TypeError(
      "Mirror requires a fixed HTTPS /api/v1 endpoint (or HTTP loopback)",
    );
  }
  return parsed.toString().replace(/\/$/, "");
}
function requestBounds(config: HederaMirrorV1Config): {
  timeout: number;
  max: number;
} {
  const timeout = config.timeout_ms ?? 8000;
  const max = config.max_response_bytes ?? DEFAULT_RESPONSE_BYTES;
  if (
    !Number.isSafeInteger(timeout) ||
    timeout < 250 ||
    timeout > 15000 ||
    !Number.isSafeInteger(max) ||
    max < 1024 ||
    max > MAX_RESPONSE_BYTES
  ) {
    throw new TypeError("Invalid Mirror request bounds");
  }
  return { timeout, max };
}

/**
 * @internal Validate caller Mirror configuration before any request is made.
 * An invalid configuration is a caller error (TypeError), never a verification result.
 */
export function checkHederaMirrorV1Config(
  config: HederaMirrorV1Config | false | undefined,
  network: HederaNetwork,
): void {
  if (config === false) return;
  const value = config ?? {};
  requestBounds(value);
  mirrorBase(value, network);
}

async function read(
  config: HederaMirrorV1Config,
  network: HederaNetwork,
  path: string,
): Promise<Json | null> {
  const { timeout, max } = requestBounds(config);
  const base = mirrorBase(config, network);
  const url = new URL(`${base}/${path}`);
  if (
    url.origin !== new URL(base).origin ||
    !url.pathname.startsWith(`${new URL(base).pathname}/`)
  ) {
    throw new TypeError("Mirror path escaped configured endpoint");
  }
  let response: Response;
  try {
    response = await (config.fetch_impl ?? fetch)(url.toString(), {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
      signal: AbortSignal.timeout(timeout),
    });
  } catch {
    throw new MirrorReadFailure("MIRROR_TRANSPORT_UNAVAILABLE");
  }
  if (response.status === 404) return null;
  if (response.status === 429)
    throw new MirrorReadFailure("MIRROR_RATE_LIMITED");
  if (!response.ok) throw new MirrorReadFailure("MIRROR_HTTP_UNAVAILABLE");
  const length = response.headers.get("content-length");
  if (length && Number(length) > max)
    throw new MirrorReadFailure("MIRROR_RESPONSE_TOO_LARGE");
  if (!response.body) throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const result = await reader.read();
      if (result.done) break;
      total += result.value.byteLength;
      if (total > max) {
        await reader.cancel().catch(() => undefined);
        throw new MirrorReadFailure("MIRROR_RESPONSE_TOO_LARGE");
      }
      chunks.push(result.value);
    }
  } catch (error) {
    if (error instanceof MirrorReadFailure) throw error;
    throw new MirrorReadFailure("MIRROR_TRANSPORT_UNAVAILABLE");
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let at = 0;
  for (const part of chunks) {
    bytes.set(part, at);
    at += part.byteLength;
  }
  try {
    return object(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)),
    );
  } catch {
    throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
  }
}
async function reassembled(
  config: HederaMirrorV1Config,
  network: HederaNetwork,
  topic: string,
  first: TopicRow,
): Promise<Uint8Array> {
  if (!first.chunk_total || first.chunk_total === 1) return first.bytes;
  const scan = async (direction: "before" | "after") => {
    const params = new URLSearchParams({
      order: direction === "before" ? "desc" : "asc",
      limit: "100",
      timestamp: `${direction === "before" ? "lte" : "gte"}:${first.consensus_timestamp}`,
    });
    const list = await read(
      config,
      network,
      `topics/${topic}/messages?${params.toString()}`,
    );
    if (!list || !Array.isArray(list.messages) || list.messages.length > 100) {
      throw new MirrorReadFailure("MIRROR_MESSAGE_REASSEMBLY_UNAVAILABLE");
    }
    return list.messages.map((item) => topicRow(item, null));
  };
  const windows: TopicRow[][] = await Promise.all([
    first.chunk_number! > 1 ? scan("before") : Promise.resolve([]),
    first.chunk_number! < first.chunk_total
      ? scan("after")
      : Promise.resolve([]),
  ]);
  // Rows are compared with the requested topic only once every row is well-formed.
  if (windows.some((window) => window.some((row) => row.topic_id !== topic))) {
    throw new MirrorContradiction("MIRROR_MESSAGE_SCOPE_MISMATCH");
  }
  const unique = new Map<number, TopicRow>([[first.sequence_number, first]]);
  for (const window of windows) {
    for (const chunk of window) {
      const existing = unique.get(chunk.sequence_number);
      if (
        existing &&
        (existing.chunk_number !== chunk.chunk_number ||
          compareBytes(existing.bytes, chunk.bytes) !== 0)
      ) {
        throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
      }
      unique.set(chunk.sequence_number, chunk);
    }
  }
  const byNumber = new Map<number, TopicRow>();
  for (const chunk of unique.values()) {
    if (chunk.chunk_group !== first.chunk_group) continue;
    if (
      chunk.chunk_total !== first.chunk_total ||
      chunk.chunk_number === null
    ) {
      throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
    }
    if (byNumber.has(chunk.chunk_number))
      throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
    byNumber.set(chunk.chunk_number, chunk);
  }
  if (byNumber.size !== first.chunk_total)
    throw new MirrorReadFailure("MIRROR_MESSAGE_REASSEMBLY_UNAVAILABLE");
  const parts: Uint8Array[] = [];
  let size = 0;
  for (let i = 1; i <= first.chunk_total; i++) {
    const chunk = byNumber.get(i);
    if (!chunk)
      throw new MirrorReadFailure("MIRROR_MESSAGE_REASSEMBLY_UNAVAILABLE");
    size += chunk.bytes.byteLength;
    if (size > MAX_LOGICAL_BYTES)
      throw new MirrorReadFailure("MIRROR_MESSAGE_TOO_LARGE");
    parts.push(chunk.bytes);
  }
  const result = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.byteLength;
  }
  return result;
}
function output(
  status: HederaPublicationObservationV1["status"],
  reason: string,
): HederaPublicationObservationV1 {
  return Object.freeze({ status, reason_code: reason, observation: null });
}

/**
 * Directly observe an explicitly scoped HCS message on a configured Hedera Mirror.
 * The locator is a claim until resolved; Mirror data is a distinct network
 * observation, not cryptographic consensus authentication. A caller-supplied
 * transaction id that is not a Hedera transaction id, and an invalid Mirror
 * configuration, throw a TypeError before any request is made.
 */
export async function resolveHederaMessageV1(
  config: HederaMirrorV1Config,
  locator: HederaMessageLocatorV1,
  subject: VerificationSubject,
): Promise<HederaMessageObservationV1> {
  // A caller-supplied transaction id must be well-formed; absent means not requested.
  const callerTransactionId: unknown = locator?.transaction_id;
  if (callerTransactionId !== undefined && callerTransactionId !== null) {
    if (typeof callerTransactionId !== "string") {
      throw new TypeError("Invalid Hedera transaction identifier");
    }
    transactionId(callerTransactionId);
  }
  if (
    locator?.hedera_network === "mainnet" ||
    locator?.hedera_network === "testnet"
  ) {
    checkHederaMirrorV1Config(config, locator.hedera_network);
  }
  return observeHederaMessageV1(config, locator, subject);
}

/**
 * @internal Observe a message whose locator came from Core or Explorer evidence.
 * A malformed transaction id in that evidence leaves it unavailable.
 */
export async function observeHederaMessageV1(
  config: HederaMirrorV1Config,
  locator: HederaMessageLocatorV1,
  subject: VerificationSubject,
): Promise<HederaMessageObservationV1> {
  if (
    !locator ||
    (locator.hedera_network !== "mainnet" &&
      locator.hedera_network !== "testnet") ||
    locator.hedera_network !== subject.hedera_network ||
    !subject.id ||
    !TOPIC.test(locator.topic_id ?? "") ||
    !Number.isSafeInteger(locator.sequence_number) ||
    locator.sequence_number < 1
  ) {
    return output("unavailable", "MIRROR_MESSAGE_LOCATOR_UNAVAILABLE");
  }
  const network = locator.hedera_network;
  const topic = locator.topic_id;
  const sequence = locator.sequence_number;
  try {
    const reply = await read(
      config,
      network,
      `topics/${topic}/messages/${sequence}`,
    );
    if (!reply) return output("unavailable", "MIRROR_MESSAGE_NOT_FOUND");
    const first = topicRow(reply, topic, sequence);
    const bytes = await reassembled(config, network, topic, first);
    let transaction: string | null = null;
    let txConsensus: string | null = null;
    if (locator.transaction_id) {
      try {
        transaction = transactionId(locator.transaction_id);
      } catch {
        throw new MirrorReadFailure("MIRROR_REFERENCE_INVALID");
      }
      const txPath = transaction.replace(/@(\d+)\./, "-$1-");
      const tx = await read(config, network, `transactions/${txPath}`);
      if (!tx) return output("unavailable", "MIRROR_TRANSACTION_NOT_FOUND");
      const transactions = tx.transactions;
      if (!Array.isArray(transactions))
        throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
      const matching = transactions.filter((item) => {
        if (!item || typeof item !== "object" || Array.isArray(item))
          return false;
        try {
          return (
            transactionId(String((item as Json).transaction_id ?? "")) ===
            transaction
          );
        } catch {
          return false;
        }
      });
      if (matching.length !== 1)
        throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
      const resolved = object(matching[0]);
      const result = requiredString(resolved.result, 64).toUpperCase();
      if (
        resolved.consensus_timestamp !== undefined &&
        resolved.consensus_timestamp !== null
      ) {
        txConsensus = requiredString(resolved.consensus_timestamp, 64);
        if (!CONSENSUS.test(txConsensus))
          throw new MirrorReadFailure("MIRROR_RESPONSE_INVALID");
      }
      // The result is compared only once the whole transaction row is well-formed.
      if (result !== "SUCCESS")
        return output("conflict", "MIRROR_TRANSACTION_FAILED");
    }
    const original = observeMirrorMessageV1({
      id: `${subject.kind}.hedera_mirror`,
      subject,
      topic_id: topic,
      sequence_number: sequence,
      message_bytes: bytes,
    });
    return Object.freeze({
      status: "resolved",
      reason_code: null,
      observation: Object.freeze({
        ...original,
        resolver_id: "hedera.mirror-rest.v1",
        facts: Object.freeze([
          ...original.facts,
          {
            key: "hedera.consensus_timestamp_exact",
            state: "available" as const,
            value: first.consensus_timestamp,
          },
          ...(transaction
            ? [
                {
                  key: "hedera.transaction_id",
                  state: "available" as const,
                  value: transaction,
                },
              ]
            : []),
          ...(txConsensus
            ? [
                {
                  key: "hedera.transaction_consensus_timestamp_exact",
                  state: "available" as const,
                  value: txConsensus,
                },
              ]
            : []),
        ]),
      }),
    });
  } catch (error) {
    if (error instanceof MirrorReadFailure)
      return output("unavailable", error.code);
    if (error instanceof MirrorContradiction)
      return output("conflict", error.code);
    throw error;
  }
}

/** Explorer-publication compatibility wrapper over the generic HCS message resolver. */
export async function resolveHederaPublicationV1(
  config: HederaMirrorV1Config,
  publication: ExplorerPublicationV1,
  subject: VerificationSubject,
): Promise<HederaPublicationObservationV1> {
  if (!publication)
    return output("unavailable", "MIRROR_MESSAGE_LOCATOR_UNAVAILABLE");
  if (
    publication.hedera_network === "mainnet" ||
    publication.hedera_network === "testnet"
  ) {
    checkHederaMirrorV1Config(config, publication.hedera_network);
  }
  return observeHederaMessageV1(
    config,
    {
      hedera_network: publication.hedera_network,
      topic_id: publication.topic_id ?? "",
      sequence_number: publication.sequence_number ?? 0,
      transaction_id: publication.transaction_id,
    },
    subject,
  );
}
