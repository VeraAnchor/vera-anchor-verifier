// Runtime-neutral Dataset parity runner. Plain script: it is evaluated once in the Node host
// against "." and once inside a node:vm context (no Buffer, process or require) against the
// esbuild browser bundle of ./dataset. It builds every byte array itself, so no value crosses
// a realm boundary, and it returns one JSON string that both paths must produce identically.
(function () {
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  function fromBase64(text) {
    const clean = text.replace(/=+$/, "");
    const out = [];
    let acc = 0;
    let bits = 0;
    for (const ch of clean) {
      acc = (acc << 6) | B64.indexOf(ch);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((acc >> bits) & 0xff);
      }
    }
    return Uint8Array.from(out);
  }
  function utf8(text) {
    return new TextEncoder().encode(text);
  }
  function chunked(bytes) {
    const mid = Math.floor(bytes.length / 2);
    return mid > 0 ? [bytes.slice(0, mid), bytes.slice(mid)] : [bytes];
  }
  function sources(list, split) {
    return list.map((file) => {
      const bytes = fromBase64(file.content_base64);
      return { path_rel: file.path_rel, source: split ? chunked(bytes) : [bytes] };
    });
  }
  async function attempt(fn) {
    try {
      return await fn();
    } catch (error) {
      return { threw: `${error && error.name}: ${error && error.message}` };
    }
  }
  const verdict = (result) => (result && result.ok === true ? "accept" : "reject");

  function stubResponse(status, body) {
    const bytes = utf8(JSON.stringify(body));
    let done = false;
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (name) => (name.toLowerCase() === "content-type" ? "application/json" : null) },
      body: {
        getReader: () => ({
          read: async () => (done ? { done: true, value: undefined } : ((done = true), { done: false, value: bytes })),
          cancel: async () => undefined,
          releaseLock: () => undefined,
        }),
        cancel: async () => undefined,
      },
    };
  }

  async function run(api, fx) {
    const out = { selected: {}, edge: {}, mainnet: {}, authorized: {}, mirror: {}, pinned: {} };
    const intentFor = (key, network) => ({
      subject: { kind: "dataset", id: key, ...(network ? { hedera_network: network } : {}) },
      expected: [],
    });

    for (const entry of fx.selected.cases) {
      const key = entry.bundle.dataset_identity.dataset_key;
      const files = fx.materials.dataset[entry.case_id];
      const report = await attempt(() => api.verifyDatasetV1WithIntent({
        bundle: entry.bundle, receipt: entry.hash_only_receipt, files: sources(files, true),
        intent: intentFor(key),
      }));
      out.selected[entry.case_id] = {
        bundle: await attempt(() => api.verifyDatasetV1Bundle(entry.bundle)),
        receipt: await attempt(() => api.verifyDatasetV1Receipt(entry.hash_only_receipt)),
        sources: await attempt(() => api.verifyDatasetV1Sources({
          bundle: entry.bundle, receipt: entry.hash_only_receipt, files: sources(files, true),
        })),
        report,
        portable: report.threw ? null : await attempt(() => {
          const portable = api.createPortableVerificationReportV1({ kind: "verification", result: report });
          return {
            report: portable,
            digest: api.computePortableVerificationReportDigestV1({ kind: "verification", result: report }),
            validation: api.validatePortableVerificationReportV1(portable),
          };
        }),
      };
    }

    for (const item of fx.edge.cases) {
      if (!["bundle", "receipt", "sources"].includes(item.kind)) continue;
      const result = await attempt(() => {
        if (item.kind === "bundle") return api.verifyDatasetV1Bundle(item.bundle);
        if (item.kind === "receipt") return api.verifyDatasetV1Receipt(item.receipt);
        return api.verifyDatasetV1Sources({ bundle: item.bundle, files: sources(item.files || [], false) });
      });
      out.edge[item.case_id] = { expect: item.expect, verdict: result.threw ? "reject" : verdict(result), result };
    }

    const m = fx.mainnet;
    const mainnetFiles = m.files.map((file) => ({
      path_rel: `${m.producer_prefix}/${file.path_rel}`,
      source: chunked(fromBase64(file.content_base64)),
    }));
    out.mainnet.sources = await attempt(() => api.verifyDatasetV1Sources({
      bundle: m.bundle, receipt: m.receipt, files: mainnetFiles.map((f) => ({ ...f })),
    }));
    out.mainnet.report = await attempt(() => api.verifyDatasetV1WithIntent({
      bundle: m.bundle, receipt: m.receipt, files: mainnetFiles.map((f) => ({ ...f })),
      intent: intentFor(m.bundle.dataset_identity.dataset_key, "mainnet"),
    }));
    out.mainnet.portable = out.mainnet.report.threw ? null : await attempt(() =>
      api.createPortableVerificationReportV1({ kind: "verification", result: out.mainnet.report }));

    // Authorized triangulation, with Core and Mirror HTTP simulated inside this realm.
    const a = fx.authorized;
    const basic = fx.selected.cases.find((c) => c.case_id === "basic-v1");
    const basicKey = basic.bundle.dataset_identity.dataset_key;
    const message = utf8(a.message_text);
    const registry = {
      _type: "core.dataset_registry.event.v1", event: "dataset_version.created",
      entity_id: `${basicKey}@3`, ts: "2026-11-06T00:00:00.000Z", actor_user_id: a.actor,
      hedera_network: "testnet", service_event_hash: "c".repeat(128),
      payload: {
        dataset_version_id: a.version, dataset_key: basicKey, version: 3,
        dataset_fingerprint: basic.bundle_expectations.dataset_fingerprint,
        manifest_hash: null, schema_hash: null, bytes_estimate: 128, row_count: 4, col_count: 2, set_active: false,
      },
    };
    const seen = [];
    const fetchImpl = async (raw, init) => {
      const url = new URL(String(raw));
      seen.push(`${(init && init.method) || "GET"} ${url.host}${url.pathname}`);
      if (url.host === "core.example.test") {
        return stubResponse(200, {
          ok: true, hedera_network: "testnet", mode: "decrypt_only", verified: null,
          topic: { name: "dataset_registry_events", topic_id: a.topic, key_version: null },
          encryption: { topic_key_version: null, user_key_version: null },
          tx: { id: "authorized-parity-tx", message_id: `${a.sequence}@${a.topic}`, transaction_id: a.tx,
            sequence_number: a.sequence, consensus_timestamp: "1234567890.123456789", status: "confirmed",
            mirror_verified: false, mirror_verified_at: null },
          hash: { expected: null, computed: null, match: null },
          message_binding: { schema_version: "vera.hcs-message-binding.v1", algorithm: "sha3-512",
            message_sha3_512: a.message_sha3_512, message_bytes: message.length },
          payload: registry,
        });
      }
      if (url.pathname === `/api/v1/topics/${a.topic}/messages/${a.sequence}`) {
        return stubResponse(200, { topic_id: a.topic, sequence_number: a.sequence,
          consensus_timestamp: "1234567890.123456789", message: a.message_base64 });
      }
      if (url.pathname === "/api/v1/transactions/0.0.77-1234567890-123456789") {
        return stubResponse(200, { transactions: [{ transaction_id: "0.0.77-1234567890-123456789",
          result: "SUCCESS", consensus_timestamp: "1234567890.123456790" }] });
      }
      throw new Error(`unexpected endpoint ${url}`);
    };
    const triangulation = await attempt(() => api.triangulateAuthorizedDatasetV1({
      core: { base_url: "https://core.example.test", auth_provider: api.createStaticBearerAuthProviderV1("parity-test-token"),
        fetch_impl: fetchImpl },
      mirror: { base_urls: { testnet: "https://mirror.example.test/api/v1" }, fetch_impl: fetchImpl },
    }, {
      bundle: basic.bundle, receipt: basic.hash_only_receipt,
      files: sources(fx.materials.dataset["basic-v1"], true),
      intent: intentFor(basicKey, "testnet"),
      hcs_reference: { message_id: `${a.sequence}@${a.topic}` },
    }));
    out.authorized = {
      triangulation, requests: seen,
      portable: triangulation.threw ? null : await attempt(() => {
        const portable = api.createPortableVerificationReportV1({
          kind: "authorized_dataset_triangulation", result: triangulation });
        return { report: portable, validation: api.validatePortableVerificationReportV1(portable) };
      }),
    };

    // Chunked Mirror message: base64 decode, reassembly and byte-wise duplicate comparison.
    const g = fx.mirror;
    const chunkRow = (seq, number, encoded) => ({
      topic_id: g.topic, sequence_number: seq, consensus_timestamp: `1700000000.0000000${seq}`,
      message: encoded, chunk_info: { number, total: 2,
        initial_transaction_id: { account_id: "0.0.5", transaction_valid_start: "1700000000.000000000" } },
    });
    const rows = [chunkRow(11, 1, g.parts_base64[0]), chunkRow(12, 2, g.parts_base64[1])];
    const mirrorFetch = async (raw) => {
      const url = new URL(String(raw));
      if (url.pathname === `/api/v1/topics/${g.topic}/messages/11`) return stubResponse(200, rows[0]);
      if (url.pathname === `/api/v1/topics/${g.topic}/messages`) {
        return stubResponse(200, { messages: url.searchParams.get("order") === "asc" ? rows : [rows[0]] });
      }
      return stubResponse(404, {});
    };
    out.mirror.chunked = await attempt(() => api.resolveHederaMessageV1({
      base_urls: { testnet: "https://mirror.example.test/api/v1" }, fetch_impl: mirrorFetch,
    }, { hedera_network: "testnet", topic_id: g.topic, sequence_number: 11 },
    { kind: "dataset", id: "parity.chunked", hedera_network: "testnet" }));

    // Pinned portable-report digest: fixed inputs, fixed 128-hex output.
    const pin = fx.pinned;
    const pinned = fx.selected.cases.find((c) => c.case_id === pin.case_id);
    const pinReport = await attempt(() => api.verifyDatasetV1WithIntent({
      bundle: pinned.bundle, receipt: pinned.hash_only_receipt,
      files: sources(fx.materials.dataset[pin.case_id], false),
      intent: intentFor(pinned.bundle.dataset_identity.dataset_key),
    }));
    out.pinned = await attempt(() => api.computePortableVerificationReportDigestV1({ kind: "verification", result: pinReport }));
    return JSON.stringify(out);
  }
  return run;
})()
