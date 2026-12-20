// Indeterminate-evidence matrix (shared byte-for-byte with the Python SDK): malformed, unusable or
// unavailable evidence is never a contradiction; only well-formed contradicting evidence is.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { createStaticBearerAuthProviderV1 } from "../../src/auth/authProviderV1.js";
import { parseDatasetRegistryVersionCreatedV1 } from "../../src/profiles/dataset/registryEventV1.js";
import { resolveAuthorizedAnchorRequestV1 } from "../../src/resolvers/coreAnchorRequestV1.js";
import { resolveAuthorizedHcsEvidenceV1 } from "../../src/resolvers/coreAuthorizedV1.js";
import { resolveExplorerExecutionV1 } from "../../src/resolvers/explorerExecutionV1.js";
import { resolveExplorerDatasetPublicationV1 } from "../../src/resolvers/explorerPublicationV1.js";
import { resolveExplorerDatasetV1 } from "../../src/resolvers/explorerPublicV1.js";
import {
  resolveHederaMessageV1,
  resolveHederaPublicationV1,
} from "../../src/resolvers/hederaMirrorV1.js";
import { triangulateAuthorizedDatasetV1 } from "../../src/triangulation/authorizedDatasetV1.js";
import { triangulateAuthorizedIngestV1 } from "../../src/triangulation/authorizedIngestV1.js";
import { triangulateDatasetV1 } from "../../src/triangulation/publicV1.js";

type Json = any;
const matrix: Json = JSON.parse(
  readFileSync(
    new URL("fixtures/indeterminateEvidenceMatrixV1.json", import.meta.url),
    "utf8",
  ),
);
const C = matrix.constants;
const cells = (name: string): [string, Json][] =>
  (matrix[name] as Json[]).map((c) => [c.id as string, c]);

function merge(base: Json, patch: Json): Json {
  if (!patch || typeof patch !== "object" || Array.isArray(patch)) return patch;
  if (!base || typeof base !== "object" || Array.isArray(base)) base = {};
  const out: Json = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    if (value && typeof value === "object" && (value as Json).$remove === true)
      delete out[key];
    else out[key] = merge(base[key], value);
  }
  return out;
}

function bodyBytes(spec: Json): Uint8Array | null {
  if (spec.body_hex !== undefined)
    return Uint8Array.from(Buffer.from(spec.body_hex, "hex"));
  if (spec.body_text !== undefined)
    return new TextEncoder().encode(spec.body_text);
  if (spec.body_json !== undefined)
    return new TextEncoder().encode(JSON.stringify(spec.body_json));
  if (spec.body_base !== undefined) {
    return new TextEncoder().encode(
      JSON.stringify(merge(matrix.bases[spec.body_base], spec.patch ?? {})),
    );
  }
  return null;
}

/** A minimal fetch Response stub; transport_failure errors while the body streams. */
function stub(spec: Json): Response {
  const status = spec.status ?? 200;
  const headers: Record<string, string> = {
    "content-type": spec.content_type ?? "application/json",
    ...(spec.headers ?? {}),
  };
  const bytes = bodyBytes(spec) ?? new Uint8Array();
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (spec.transport_failure)
        controller.error(new TypeError("network failure"));
      else {
        if (bytes.byteLength) controller.enqueue(bytes);
        controller.close();
      }
    },
  });
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name: string) => headers[name.toLowerCase()] ?? null },
    body,
  } as unknown as Response;
}

function counted(handler: (url: URL, init?: RequestInit) => Response) {
  const calls: string[] = [];
  const fetch_impl = (async (
    raw: string | URL | Request,
    init?: RequestInit,
  ) => {
    const url = new URL(String(raw));
    calls.push(url.toString());
    return handler(url, init);
  }) as typeof fetch;
  return { calls, fetch_impl };
}

const core = (fetch_impl: typeof fetch) => ({
  base_url: C.core_base_url,
  auth_provider: createStaticBearerAuthProviderV1("test-api-key"),
  fetch_impl,
});
const mirrorConfig = (extra: Json, fetch_impl: typeof fetch) => ({
  base_urls: { testnet: C.mirror_base_url },
  fetch_impl,
  ...extra,
});

describe("indeterminate-evidence matrix", () => {
  it.each(cells("core_authorized_cells"))(
    "authorized Core read: %s",
    async (_id, cell: Json) => {
      const { fetch_impl } = counted(() => stub(cell.response));
      const out = await resolveAuthorizedHcsEvidenceV1(core(fetch_impl), {
        ...C.core_request,
        ...(cell.request ?? {}),
      });
      expect([out.status, out.reason_code]).toEqual([
        cell.expect.status,
        cell.expect.reason_code,
      ]);
    },
  );

  it.each(cells("core_anchor_request_cells"))(
    "Core anchor request: %s",
    async (_id, cell: Json) => {
      const { fetch_impl } = counted(() => stub(cell.response));
      const out = await resolveAuthorizedAnchorRequestV1(
        core(fetch_impl),
        C.anchor_request,
      );
      expect([out.status, out.reason_code]).toEqual([
        cell.expect.status,
        cell.expect.reason_code,
      ]);
    },
  );

  it.each(cells("mirror_message_cells"))(
    "Mirror message from evidence: %s",
    async (_id, cell: Json) => {
      const { fetch_impl } = counted((url) =>
        url.pathname.includes("/transactions/")
          ? stub({
              body_json: {
                transactions: [
                  merge(
                    matrix.bases.mirror_transactions.transactions[0],
                    cell.mirror.transactions_patch ?? {},
                  ),
                ],
              },
            })
          : stub({
              body_base: "mirror_topic_message",
              patch: cell.mirror.message_patch ?? {},
            }),
      );
      const out = await resolveHederaPublicationV1(
        mirrorConfig({}, fetch_impl),
        { ...C.publication, ...cell.publication },
        C.dataset_subject,
      );
      expect([out.status, out.reason_code]).toEqual([
        cell.expect.status,
        cell.expect.reason_code,
      ]);
    },
  );

  it.each(cells("caller_error_cases"))(
    "caller error before any request: %s",
    async (_id, cell: Json) => {
      const { calls, fetch_impl } = counted(() => stub({ status: 500 }));
      const mirror = mirrorConfig(cell.mirror_config ?? {}, fetch_impl);
      let run: () => Promise<unknown>;
      if (cell.entry === "resolve_hedera_message") {
        run = () =>
          resolveHederaMessageV1(
            mirror,
            {
              hedera_network: "testnet",
              topic_id: C.publication.topic_id,
              sequence_number: C.publication.sequence_number,
              transaction_id: C.publication.transaction_id,
              ...cell.locator,
            },
            C.dataset_subject,
          );
      } else if (cell.entry === "core_authorized") {
        run = () =>
          resolveAuthorizedHcsEvidenceV1(core(fetch_impl), {
            network: "testnet",
            include_decrypted: true,
            ...cell.request,
          });
      } else if (cell.entry === "authorized_dataset") {
        run = () =>
          triangulateAuthorizedDatasetV1({ core: core(fetch_impl), mirror }, {
            intent: { subject: C.dataset_subject, expected: [] },
            hcs_reference: cell.hcs_reference,
          } as never);
      } else if (cell.entry === "authorized_ingest") {
        run = () =>
          triangulateAuthorizedIngestV1({ core: core(fetch_impl), mirror }, {
            intent: { subject: C.ingest_subject, expected: [] },
            anchor_request: {
              id: C.anchor_request.id,
              proof_date: C.anchor_request.proof_date,
            },
            hcs_reference: cell.hcs_reference,
          } as never);
      } else {
        run = () =>
          triangulateDatasetV1(
            { explorer: { base_url: C.explorer_base_url, fetch_impl }, mirror },
            { intent: { subject: C.dataset_subject, expected: [] } } as never,
          );
      }
      await expect(run()).rejects.toThrow(TypeError);
      expect(calls).toEqual([]);
    },
  );

  it.each(cells("explorer_dataset_cells"))(
    "Explorer public record: %s",
    async (_id, cell: Json) => {
      const { fetch_impl } = counted(() => stub(cell.response));
      const out = await resolveExplorerDatasetV1(
        { base_url: C.explorer_base_url, fetch_impl },
        C.explorer_dataset_request,
      );
      expect([out.status, out.reason_code]).toEqual([
        cell.expect.status,
        cell.expect.reason_code,
      ]);
    },
  );

  it.each(cells("explorer_publication_cells"))(
    "Explorer publication disclosure: %s",
    async (_id, cell: Json) => {
      const { fetch_impl } = counted((url) =>
        url.pathname === "/v1/hcs/verify-decrypt"
          ? stub(cell.response)
          : stub({ body_base: "explorer_dataset_row" }),
      );
      const out = await resolveExplorerDatasetPublicationV1(
        { base_url: C.explorer_base_url, fetch_impl },
        C.explorer_dataset_request,
      );
      expect(out.public_record.status).toBe("resolved");
      expect([out.disclosure.status, out.disclosure.reason_code]).toEqual([
        cell.expect.status,
        cell.expect.reason_code,
      ]);
    },
  );

  it.each(cells("explorer_execution_cells"))(
    "Explorer execution: %s",
    async (_id, cell: Json) => {
      const { fetch_impl } = counted(() => stub(cell.response));
      const out = await resolveExplorerExecutionV1(
        { base_url: C.explorer_base_url, fetch_impl },
        C.execution_request,
      );
      expect([out.status, out.reason_code]).toEqual([
        cell.expect.status,
        cell.expect.reason_code,
      ]);
    },
  );

  it.each(cells("dataset_registry_event_cells"))(
    "Dataset registry event: %s",
    (_id, cell: Json) => {
      const payload = Object.hasOwn(cell, "payload")
        ? cell.payload
        : merge(matrix.bases.dataset_registry_event, cell.patch);
      const out = parseDatasetRegistryVersionCreatedV1(payload, "testnet");
      expect([out.status, out.reason_code]).toEqual([
        cell.expect.status,
        cell.expect.reason_code,
      ]);
    },
  );
});
