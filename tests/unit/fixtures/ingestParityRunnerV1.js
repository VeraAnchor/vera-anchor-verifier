// Runtime-neutral Ingest payload-anchor runner. Plain script: evaluated in the Node host against
// "." and inside a node:vm context (no Buffer, process or require) against the esbuild browser
// bundle of ./ingest. It runs the Core vectors and every decision-matrix cell, building all
// bytes itself, and returns one JSON string that both paths must produce identically.
(function () {
  const B64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const utf8 = (text) => new TextEncoder().encode(text);
  function toBase64(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i];
      const b = bytes[i + 1];
      const c = bytes[i + 2];
      const t = (a << 16) | ((b ?? 0) << 8) | (c ?? 0);
      out +=
        B64[(t >> 18) & 63] +
        B64[(t >> 12) & 63] +
        (b === undefined ? "=" : B64[(t >> 6) & 63]) +
        (c === undefined ? "=" : B64[t & 63]);
    }
    return out;
  }
  function fromHex(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++)
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  const clone = (value) => JSON.parse(JSON.stringify(value));
  function stubResponse(status, body, raw) {
    const bytes = utf8(raw === undefined ? JSON.stringify(body) : raw);
    let done = false;
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: {
        get: (name) =>
          name.toLowerCase() === "content-type" ? "application/json" : null,
      },
      body: {
        getReader: () => ({
          read: async () =>
            done
              ? { done: true, value: undefined }
              : ((done = true), { done: false, value: bytes }),
          cancel: async () => undefined,
          releaseLock: () => undefined,
        }),
        cancel: async () => undefined,
      },
    };
  }

  function withReceiptId(api, receipt) {
    const draft = { ...receipt, receipt_id: "0".repeat(128) };
    return {
      ...draft,
      receipt_id: api.verifyIngestV1Receipt(draft).computed.receipt_id,
    };
  }

  function scenario(api, fx, setup) {
    const C = fx.matrix.constants;
    const chain = fx.chain;
    const cases = Object.fromEntries(
      fx.local_decrypt.cases.map((entry) => [entry.id, entry]),
    );
    const row = { ...clone(chain.core_anchor_request), ...(setup.row ?? {}) };
    if (setup.committed_receipt === "not_object")
      row.payload_json = "not-a-receipt";
    if (setup.committed_receipt === "missing") row.payload_json = null;
    if (setup.committed_receipt === "resigned_pointer") {
      const receipt = clone(chain.committed_receipt);
      receipt.pointers = {
        ...receipt.pointers,
        evidence_pointer: receipt.pointers.evidence_pointer.replace(
          /-v1$/,
          "-v2",
        ),
      };
      row.payload_json = withReceiptId(api, receipt);
    }
    if (setup.committed_receipt === "self_inconsistent") {
      row.payload_json = { ...clone(chain.committed_receipt), receipt_id: "0".repeat(128) };
    }
    if (setup.committed_receipt === "malformed") {
      row.payload_json = { v: "v1", kind: "ingest_receipt", mode: "register_and_anchor" };
    }
    if (setup.core_anchor === "invalid_response") delete row.anchor_hash;

    let corePayload = clone(chain.envelope);
    if (setup.core_payload === "null") corePayload = null;
    if (setup.core_payload === "version_1") corePayload._schema.version = 1;
    if (setup.core_payload === "unknown_field") corePayload.payload.extra = 1;
    if (setup.core_payload === "anchor_hash_altered")
      corePayload.payload.anchor_hash = "7".repeat(128);

    const ledgerText =
      setup.ledger_message && setup.ledger_message !== "chain"
        ? cases[setup.ledger_message].message_utf8
        : chain.ledger_message.message_utf8;
    const mirrorText =
      setup.mirror === "other_bytes"
        ? "conflicting-ledger-message"
        : ledgerText;
    const tx = {
      id: "authorized-matrix-tx",
      message_id: C.message_id,
      transaction_id: C.transaction_id,
      sequence_number: C.sequence_number,
      consensus_timestamp: C.consensus_timestamp,
      status: "confirmed",
      mirror_verified: false,
      mirror_verified_at: null,
      ...(setup.core_tx ?? {}),
    };
    const txPath = C.transaction_id
      .replace(/@(\d+)\./, "-$1-")
      .replace(/\.(\d+)$/, "-$1");

    const fetch_impl = async (raw, init) => {
      const url = new URL(String(raw));
      if (
        url.host === "core.example.test" &&
        url.pathname === `/v1/merkle/anchor/requests/${row.id}`
      ) {
        if (
          init.method !== "GET" ||
          url.searchParams.get("proof_date") !== row.proof_date ||
          url.searchParams.get("hedera_network") !== "testnet"
        )
          return stubResponse(400, { error: "bad request" });
        if (setup.core_anchor === "forbidden")
          return stubResponse(403, { error: "forbidden" });
        if (setup.core_anchor === "rejected")
          return stubResponse(422, { error: "rejected" });
        if (setup.core_anchor === "unparseable")
          return stubResponse(200, null, "{not json");
        if (setup.core_anchor === "other_record")
          return stubResponse(200, {
            ok: true,
            result: { ...row, id: "00000000-0000-4000-8000-000000000000" },
          });
        return stubResponse(200, { ok: true, result: row });
      }
      if (
        url.host === "core.example.test" &&
        url.pathname === "/v1/hcs/verify-decrypt"
      ) {
        return stubResponse(200, {
          ok: true,
          hedera_network: "testnet",
          mode: "decrypt_only",
          verified: null,
          topic: {
            name: "merkle_anchor_events",
            topic_id: C.topic_id,
            key_version: null,
          },
          encryption: { topic_key_version: null, user_key_version: null },
          tx,
          hash: { expected: null, computed: null, match: null },
          message_binding: {
            schema_version: "vera.hcs-message-binding.v1",
            algorithm: "sha3-512",
            message_sha3_512: fx.digests[ledgerText],
            message_bytes: utf8(ledgerText).length,
          },
          payload: corePayload,
        });
      }
      if (
        url.host === "mirror.example.test" &&
        url.pathname ===
          `/api/v1/topics/${C.topic_id}/messages/${C.sequence_number}`
      ) {
        if (setup.mirror === "unavailable") return stubResponse(404, {});
        return stubResponse(200, {
          topic_id: C.topic_id,
          sequence_number: C.sequence_number,
          consensus_timestamp: C.consensus_timestamp,
          message: toBase64(utf8(mirrorText)),
        });
      }
      if (
        url.host === "mirror.example.test" &&
        url.pathname === `/api/v1/transactions/${txPath}`
      ) {
        const transaction = {
          transaction_id: txPath,
          result: "SUCCESS",
          consensus_timestamp:
            setup.mirror_tx === "other_consensus"
              ? "1766059200.000000009"
              : C.consensus_timestamp,
        };
        if (setup.mirror_tx === "no_consensus")
          delete transaction.consensus_timestamp;
        return stubResponse(200, { transactions: [transaction] });
      }
      throw new Error(`Unexpected endpoint ${url.toString()}`);
    };

    const held = {
      committed: () => clone(chain.committed_receipt),
      returned_matching: () => clone(chain.held_receipts.returned_matching),
      returned_other_payload_hash: () =>
        clone(chain.held_receipts.returned_other_payload_hash),
      returned_without_references: () =>
        clone(chain.held_receipts.returned_without_references),
      self_inconsistent: () => ({
        ...clone(chain.held_receipts.returned_matching),
        receipt_id: "0".repeat(128),
      }),
    };
    const input = {
      bundle: clone(fx.bundle),
      material: { kind: "json", value: clone(fx.material) },
      intent: {
        subject: {
          kind: "ingest",
          id: fx.bundle.identity.object_key,
          hedera_network: "testnet",
        },
        expected: [],
      },
      anchor_request: {
        id: row.id,
        proof_date: chain.core_anchor_request.proof_date,
      },
      ...(setup.held_receipt
        ? { held_receipt: held[setup.held_receipt]() }
        : {}),
      ...(setup.ledger_decrypt
        ? {
            ledger_decrypt: {
              message: utf8(
                setup.ledger_decrypt.message === "other"
                  ? cases.anchor_hash_case_0.message_utf8
                  : ledgerText,
              ),
              key:
                setup.ledger_decrypt.key === "wrong"
                  ? new Uint8Array(32).fill(0x5a)
                  : fromHex(chain.ledger_message.key_hex),
            },
          }
        : {}),
    };
    const config = {
      core: {
        base_url: "https://core.example.test",
        auth_provider: api.createStaticBearerAuthProviderV1("matrix-token"),
        fetch_impl,
      },
      mirror: {
        base_urls: { testnet: "https://mirror.example.test/api/v1" },
        fetch_impl,
      },
    };
    return { config, input };
  }

  async function withoutCrypto(fn) {
    const descriptor = Object.getOwnPropertyDescriptor(globalThis, "crypto");
    Object.defineProperty(globalThis, "crypto", {
      value: undefined,
      configurable: true,
      writable: true,
    });
    try {
      return await fn();
    } finally {
      if (descriptor) Object.defineProperty(globalThis, "crypto", descriptor);
      else delete globalThis.crypto;
    }
  }

  async function matrixCell(api, fx, cell) {
    const { config, input } = scenario(api, fx, cell.setup);
    const run = () => api.triangulateAuthorizedIngestV1(config, input);
    const result =
      cell.setup.crypto === "unavailable"
        ? await withoutCrypto(run)
        : await run();
    const findings = {};
    for (const id of Object.keys(cell.expect.findings)) {
      const matches = result.report.findings.filter(
        (entry) => entry.check_id === id,
      );
      findings[id] =
        matches.length === 1 ? matches[0].outcome : `count:${matches.length}`;
    }
    const portable = api.createPortableVerificationReportV1({
      kind: "authorized_ingest_triangulation",
      result,
    });
    const validation = api.validatePortableVerificationReportV1(
      JSON.parse(JSON.stringify(portable)),
    );
    const summary = {};
    for (const key of Object.keys(cell.expect.payload_anchor))
      summary[key] = result.payload_anchor[key];
    return {
      consistency: result.consistency,
      findings,
      payload_anchor: summary,
      claim_boundary: result.payload_anchor.claim_boundary,
      report_sha3_512: portable.report_sha3_512,
      validation: validation.status,
      aggregate_current: validation.aggregate_interpretation
        ? validation.aggregate_interpretation.current
        : null,
    };
  }

  async function vectors(api, fx) {
    const out = {};
    for (const entry of fx.hazards.cases) {
      const r = api.computeCorePayloadCommitmentV1(
        JSON.parse(entry.input_json_text),
      );
      out[`hazard.${entry.id}`] =
        r.status === "computed"
          ? [r.payload_hash, r.payload_bytes, r.excluded_paths]
          : r.reason_code;
    }
    for (const entry of fx.payload_hash.cases) {
      if (!entry.input || entry.input.payload_json === undefined) continue;
      const value =
        entry.input.payload_json_text !== undefined
          ? JSON.parse(entry.input.payload_json_text)
          : entry.input.payload_json;
      const r = api.computeCorePayloadCommitmentV1(value);
      out[`payload.${entry.id}`] =
        r.status === "computed"
          ? [r.payload_hash, r.payload_bytes, r.excluded_paths]
          : r.reason_code;
    }
    for (const entry of fx.anchor_hash.cases) {
      const parsed = api.parseMerkleAnchorEnvelopeV2(entry.expected.envelope);
      out[`envelope.${entry.id}`] =
        parsed.status === "ok"
          ? api.computeEnvelopePayloadHashV1(parsed.envelope)
          : parsed.reason_code;
    }
    for (const entry of fx.local_decrypt.cases) {
      const r = await api.decryptLedgerMessageV1(
        utf8(entry.message_utf8),
        fromHex(entry.key_hex),
      );
      out[`decrypt.${entry.id}`] =
        r.status === "decrypted"
          ? [r.status, new TextDecoder().decode(r.plaintext)]
          : [r.status, r.reason_code];
    }
    return out;
  }

  return async function run(api, fx) {
    const matrix = {};
    for (const cell of fx.matrix.cells)
      matrix[cell.id] = await matrixCell(api, fx, cell);
    return JSON.stringify({ vectors: await vectors(api, fx), matrix });
  };
})();
