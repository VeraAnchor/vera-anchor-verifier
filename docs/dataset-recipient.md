# Checking a Dataset you received

You were sent a folder of files and a `bundle.json`. You want to know two things before you use the folder:

1. **Is this the release I expected?** The files match the bundle, and the bundle is the one you were told to expect.
2. **Is the folder exactly that release?** Nothing is missing and nothing extra came along.

The verifier answers the first question for the files you list. It does not list folders, so it cannot answer the second on its own. `examples/dataset-recipient.mjs` does both and reports them separately.

## Run it

From a repository checkout, after `npm ci` and `npm run build`:

```sh
node examples/dataset-recipient.mjs \
  examples/dataset-recipient/trusted/r2.reference.json \
  examples/dataset-recipient/deliveries/r2/bundle.json \
  examples/dataset-recipient/deliveries/r2/files
```

This checks the synthetic release R2 against the recipient's R2 reference, prints a JSON result with `"outcome": "allow"`, and exits `0`.

To see a block, check the older release R1 against the same R2 reference:

```sh
node examples/dataset-recipient.mjs \
  examples/dataset-recipient/trusted/r2.reference.json \
  examples/dataset-recipient/deliveries/r1/bundle.json \
  examples/dataset-recipient/deliveries/r1/files
```

R1 is internally consistent, but it is not the release this recipient expects. The result is `"outcome": "deny"` with `EXPECTED_DIGEST_MISMATCH`, exit `1`.

## What you must already hold

The reference file is yours. Get its contents from the sender through a channel you trust (a signed notice, a contract annex, a call), separately from the delivery. **Never fill it in from the `bundle.json` or the folder you are checking**: a delivery that supplies its own expectations always passes.

| Field | What it pins | Where it comes from |
|---|---|---|
| `intent.subject.id` | Which dataset this is (the producer's dataset key) | Agreed with the sender |
| `intent.expected[]` with `key: "bundle_digest"` | Which release: the bundle digest covers every path, every file's bytes, the dataset key and the version label | Announced by the sender for this release |
| `inventory` | Every file path the release contains | Announced by the sender for this release |
| `policy` | What must hold before you accept | Your own decision |

The expected commitment has this exact shape. Only `digest` changes between releases:

```json
{
  "key": "bundle_digest",
  "kind": "digest",
  "contract": "hf-contract-v1",
  "material": "json",
  "domain": "va:dataset:bundle:v1",
  "digest": "<128 hex characters>"
}
```

The policy must require all four checks. The example refuses a reference that leaves any out:

```json
{
  "schema_version": "va.verification-policy.v1",
  "subject": { "kind": "dataset", "id": "<same id as the intent>" },
  "report_kind": "verification",
  "required_checks": [
    "dataset.source_binding",
    "dataset.bundle_consistency",
    "intent.subject",
    "intent.commitment.bundle_digest"
  ],
  "on_unresolved": "deny"
}
```

The reference layout (`intent`, `policy`, `inventory` in one file) belongs to this example. `intent` and `policy` are the SDK's own contracts; `inventory` is a plain list of relative paths.

## Reading the result

```json
{
  "outcome": "deny",
  "verifier": {
    "scope": "files listed in the recipient inventory",
    "decision": "allow",
    "reason_codes": [],
    "findings": [],
    "differs_from_bundle": []
  },
  "folder": {
    "scope": "every entry in the delivery folder",
    "decision": "deny",
    "missing": [],
    "unexpected": ["old-findings.csv"],
    "unsupported": [],
    "truncated": false
  },
  "consumed": null
}
```

- `verifier` is the SDK's policy decision over the files in your inventory. `findings` lists every check that did not pass. `differs_from_bundle` names expected files whose bytes do not match the bundle.
- `folder` compares the folder's entries with your inventory. `missing` and `unexpected` are relative names; an unexpected directory ends in `/` and is not opened. `unsupported` lists symbolic links and other entries that are not regular files.
- `outcome` is `allow` only when both are `allow`.
- `consumed` is what the example read from the admitted files. It is `null` unless the outcome is `allow`.

`receipt_binding` appears in `findings` as `indeterminate` because this example supplies no receipt. That is expected and is not one of the required checks.

| Exit code | Meaning | What to do |
|---|---|---|
| `0` | `allow`: the folder is exactly the expected release | Use the admitted bytes |
| `1` | `deny`: wrong release, changed file, or folder not exact | Do not use the folder; the result says which part failed |
| `2` | `review`: a required check could not be resolved | Do not use the folder until resolved |
| `64` | The reference, the bundle or the arguments are not usable | Fix the input; nothing was decided |
| `70` | The check could not run (for example an unreadable path) | Fix the environment; nothing was decided |

## Listed files are not the whole folder

The stock command verifies the files you list and says nothing about anything else in the folder:

```sh
npx vera-anchor verify dataset --bundle bundle.json --sources sources.json \
  --source-root DELIVERY --intent intent.json --policy policy.json
```

| Delivery | `verify dataset` with your inventory as `sources.json` | This example |
|---|---|---|
| Expected release, complete | `allow`, exit 0 | `allow`, exit 0 |
| Expected release plus a stale extra file | `allow`, exit 0 | `deny`: `unexpected` names the file |
| Expected release with a file missing | exit 70, no file named | `deny`: `missing` names the file |
| Expected release with one file swapped | `deny`, `SOURCE_MISMATCH` | `deny`: `differs_from_bundle` names the file |

An `allow` from `verify dataset` means "these listed files are that release". It is not permission to load every file in the directory. If your next step reads the whole folder, check the whole folder first.

## What "admitted" covers

The example reads each expected file once, verifies those bytes in memory, and hands the same bytes to the consumer. A file that changes on disk after it was read does not affect what was verified or consumed.

It does not lock the folder. An entry added after the folder was listed is not detected, and the folder on disk is not guaranteed to still match once the command returns. Consume the returned bytes, or copy them somewhere you control; do not go back to the delivery folder.

Example limits: 256 inventory paths, 1,024 folder entries, 64 MiB per file. Files are held in memory, so use the library API with streamed sources for large datasets.

## What this does not establish

- **Who made the bundle.** Nothing here authenticates the sender. Your reference channel carries that trust.
- **Ledger publication.** This is an offline check. See `docs/cli.md` for public verification.
- **That the content is right.** Both synthetic releases score seven of eight; verification tells them apart but does not judge either.
- **Byte-equivalent variants.** A file re-saved with different line endings is a different file and is denied.

## The synthetic releases

`examples/dataset-recipient/` holds two fictional AI assessment releases with the same dataset key and different version labels. Both close seven of eight tests: R1 leaves T04 open, R2 leaves T08 open. `report.txt`, `findings.csv` and `scope.json` all differ between them. The bundles were produced by the Vera Anchor Python producer SDK 0.3.0; the digests in `trusted/` were taken from the producer's own output, not from the bundle files.
