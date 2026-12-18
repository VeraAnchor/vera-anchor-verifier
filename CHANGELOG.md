# Changelog

All notable changes to `@veraanchor/verifier` are documented here.

## [0.3.2] - 2026-12-17

### Fixed

- `createPortableVerificationReportV1` and `validatePortableVerificationReportV1`
  no longer reject an `authorized_dataset_triangulation` result whose Dataset
  source verification failed while every cross-source relationship was
  consistent. `triangulateAuthorizedDatasetV1` reports any failed finding,
  including a failed source check, as consistency `conflict`. The report builder
  and validator accepted `conflict` only from a relationship or resolution
  conflict and threw `Inconsistent authorized Dataset aggregate`. They now also
  expect `conflict` when any report finding failed. Report schema, digest inputs
  and digests for results that already built are unchanged.

## [0.3.1] - 2026-12-17

### Added

- `@veraanchor/verifier/dataset`: a browser-safe Dataset export. It contains
  `verifyDatasetV1WithIntent`, `verifyDatasetV1Sources`, `verifyDatasetV1Bundle`,
  `verifyDatasetV1Receipt`, `triangulateAuthorizedDatasetV1`, the Core
  authorized-resolver config and types, `AuthProviderV1` with
  `createStaticBearerAuthProviderV1`, the Hedera Mirror resolver, and portable
  report creation, digest and validation. It imports no `node:*` module and
  excludes policy evaluation, execution, HCS standards and zlib.
- Browser SHA3-512 uses `@noble/hashes`. It is selected through the package
  `imports` map (`#sha3-hasher`, `browser` condition); Node keeps `node:crypto`.
- Tests that bundle `./dataset` for the browser, assert it has no `node:*` import,
  and run the Dataset golden vectors through that bundle in a `node:vm` context
  without `Buffer`, `process` or `require`, comparing every finding, digest and
  accept/reject result with the Node `"."` export. One portable-report digest is
  pinned.

### Changed

- Dataset-reachable code no longer uses `Buffer`, `node:path` or `node:crypto`
  directly (internal byte and path helpers; SHA3-512 through `#sha3-hasher`).
  Node behavior and the `"."` export are unchanged: all outputs are byte-identical.
- New runtime dependency: `@noble/hashes`. It is imported only when a bundler
  resolves the `browser` condition.

## [0.3.0] - 2026-12-17

### Breaking changes

- Dataset v1 evidence that previous versions accepted is now rejected:
  non-canonical `path_rel` (`../x`, `a/../b`, `/abs/x`, `./x`, `a//b`, `a\b`,
  `.`, control characters, a drive prefix), string `follow_symlinks` or
  `redact_paths` in bundle or receipt rules, receipt metadata nested deeper than
  8, and a receipt whose `hedera_network` contradicts its `core` records.
- `path_rel` is no longer trimmed, so a bundle whose `path_rel` has leading or
  trailing spaces is verified against exactly those bytes.

### Security

- Dataset v1 bundle parsing rejects a `path_rel` that is not already in the
  normalised form the bundle declares (`posix_rel_no_dotdot`): `../x`,
  `a/../b`, `/abs/x`, `./x`, `a//b`, `a\b`, NUL, `.`.
- Dataset v1 receipt parsing rejects a receipt whose `hedera_network` is
  contradicted by `core.dataset`, `core.version` or `core.published`
  `hedera_network` (same cross-check as the SDK and gateway).
- Dataset v1 `path_rel` also rejects control characters (U+0000-U+001F,
  U+007F) and a drive prefix (`^[A-Za-z]:`).
- `follow_symlinks` and `redact_paths` in bundle and receipt rules must be JSON
  booleans; the string `"false"` is rejected (was read as a flag).
- Receipt metadata depth limit lowered from 16 to 8 (gateway limit; arrays
  over 256 items were already rejected).

### Fixed

- `path_rel` is read exactly as given (no trim), so SDK bundles for file names
  with leading or trailing spaces verify.
- `verifyDatasetV1Sources` compares source files against the parsed bundle, so
  upper-case digests no longer cause false mismatches.
- `verifyDatasetV1Sources` takes source paths verbatim like bundle mode, so an
  SDK bundle for a file name with leading or trailing spaces verifies in both
  modes. Ingest and CLI source paths keep the trim check.

### Added

- Shared Dataset v1 edge-case conformance vectors
  (`tests/unit/fixtures/dataset-v1-edge-vectors.json`).

## [0.2.0] - 2026-11-12

### Added

- Authenticated Dataset and Ingest verification through caller-authorized Vera Anchor Core acquisition, local recomputation, and independent Hedera Mirror corroboration.
- `AuthProviderV1` and `createStaticBearerAuthProviderV1` for explicit authenticated evidence acquisition.
- Authenticated Dataset and Ingest portable-report and policy workflows.
- Hermetic authenticated integration coverage for authorization failure, Mirror unavailability, Core/Hedera conflicts, local commitment contradictions, and credential isolation.
- Offline, policy, and authenticated Ingest examples, plus an authenticated Dataset example.

### Changed

- Separated deterministic repository tests from live public conformance so ordinary CI does not depend on Vera Anchor Explorer or Hedera Mirror availability.
- Added an explicit live-conformance test command for pinned Dataset, Ingest and SAGE mainnet verification.
- Added functional top-level CLI help for `--help`, `-h`, and `help`, with successful exit status while preserving malformed-input exit behavior.

### Security

- Authenticated credentials are scoped to the configured Core resolver and are not forwarded to Hedera Mirror, Vera Anchor Explorer, redirects, or evidence-selected URLs.
- Core authorization, service-assisted decryption, and server verification fields are not treated as verification proof.
- Authenticated portable reports exclude authorization credentials and raw decrypted payloads.

## [0.1.0] - 2026-11-03

Initial public release.

### Added

- Deterministic Dataset and Ingest verification, including source, bundle and receipt checks.
- Explicit public triangulation through Vera Anchor Explorer and Hedera Mirror observations.
- SAGE execution verification with caller-controlled execution scope.
- Pinned HCS-1, HCS-2, HCS-11, HCS-13, HCS-14 and HCS-26 verification.
- HCS-26 canonical manifest verification and integrity verification of manifest-declared HCS-1 files.
- Canonical portable verification reports and deterministic report validation.
- Relying-party policy evaluation with `allow`, `review` and `deny` decisions.
- `vera-anchor` CLI for offline, public, standards, report and policy workflows.

### Assurance boundary

The v0.1 release provides deterministic integrity verification and supported Mirror corroboration. It does not claim Hedera consensus-signature authentication, DID-controller or publisher-key authentication, historical account ownership, factual truth, or independent cryptographic binding of Explorer-assisted decrypted plaintext to publication ciphertext.
