# Conformance

The verifier is qualified against deterministic fixtures and live public observations. Conformance exists to demonstrate that the SDK reproduces supported Vera Anchor commitment contracts and preserves the same verification semantics across offline and networked workflows.

## Current coverage

Release qualification includes:

- Dataset offline recomputation and mainnet public triangulation;
- Ingest offline recomputation and mainnet public triangulation;
- authenticated Dataset verification through authorized Core acquisition, local recomputation, Hedera Mirror corroboration, portable reporting, and policy evaluation;
- authenticated Ingest verification through authorized Core acquisition, receipt verification, local commitment recomputation, Hedera Mirror corroboration, portable reporting, and policy evaluation;
- credential-isolation and fail-closed authenticated acquisition behavior;
- SAGE execution verification using pinned mainnet evidence;
- independent HCS standards resolution for supported HCS-1, HCS-2, HCS-11, HCS-13, HCS-14 and HCS-26 references;
- HCS-26 manifest and declared-file integrity resolution;
- explicit network-scope and no-fallback behavior;
- Vera Anchor Explorer public-record resolution;
- Hedera Mirror corroboration;
- portable report validation and policy evaluation;
- positive and adversarial cases for supported commitment and resolver boundaries;
- the source-failure aggregate matrix (source x registry x observation, 36 cells) for authorized Dataset and Ingest triangulation, plus 8 public execution cells (Mirror x source x comparison), 18 invalid-resolution cells (public, authorized Dataset and authorized Ingest, each resolution earlier releases reported as invalid, malformed or contradicting, with and without a source failure, plus saved reports that record it) and 54 Hedera Mirror response cells (malformed, unparseable, empty and error responses versus well-formed contradicting data, through the real Mirror resolvers, for all four kinds), shared byte-for-byte with the Python SDK (`tests/unit/fixtures/sourceFailureAggregateMatrixV1.json`);
- the forms of Core's `proof_date` the verifier accepts or rejects (`tests/unit/fixtures/coreProofDateFormsV1.json`) and the Dataset reconstruction-context digest vectors (`tests/unit/fixtures/datasetReconstructionContextV1.json`), both shared byte-for-byte with the Python SDK;
- portable reports saved by `@veraanchor/verifier` 0.3.1 and 0.3.2 and `vera-anchor-verifier` 0.2.1 and 0.2.2, including `execution_triangulation` reports, which must validate unchanged and report the expected `aggregate_interpretation` (`tests/unit/fixtures/legacyPortableReportsV1.json`, `tests/unit/fixtures/legacyExecutionReportsV1.json`);
- the indeterminate-evidence matrix: well-formed contradicting versus malformed, unusable or unavailable responses from Core authorized reads, Core anchor requests, Hedera Mirror, Vera Anchor Explorer Dataset, publication and execution records and Dataset registry events, and caller errors that throw before any request, through the real resolvers, shared byte-for-byte with the Python SDK (`tests/unit/fixtures/indeterminateEvidenceMatrixV1.json`);
- portable reports saved by `@veraanchor/verifier` 0.4.0 and `vera-anchor-verifier` 0.4.0 (byte-identical between the two), which must validate unchanged and report the expected `aggregate_interpretation` and policy decision under the current rule (`tests/unit/fixtures/legacyIndeterminateReportsV1.json`).

Live tests depend on external public services and therefore validate both the verifier's live acquisition and verification paths and the continued availability of the pinned public evidence. A live service outage or unavailable observation is not treated as a successful verification result.

Authenticated integration tests are hermetic and do not require production Vera Anchor credentials. External Core and Mirror transport is simulated at the HTTP boundary while the SDK's authentication, resolution, verification, triangulation, reporting, and policy code executes normally.

## Fixture requirements

Conformance fixtures must identify the relevant evidence profile/version, source provenance, Hedera network, independently expected subject or digest, required checks and expected outcomes, and whether a test is deterministic/offline or depends on live public services.

Fixtures must not contain production credentials, private tenant evidence or other confidential material. Missing fixture data must never be replaced with fabricated successful observations.

Test authorization material must be explicitly non-production and must not authenticate against any externally reachable service.

## Reproducibility

Offline fixtures are expected to produce deterministic results from the same bytes and caller-supplied intent. Networked conformance uses exact references and explicit network selection; it must not silently substitute a different Hedera network, latest registry state or unrelated public record.

The deterministic repository test suite is part of the ordinary release qualification and CI gate:

```sh
npm test
```

Live public conformance is run separately because it depends on externally available Vera Anchor Explorer and Hedera Mirror observations:

```sh
npm run test:live
```

The live conformance suite preserves fail-closed verification semantics. External service unavailability, unresolved evidence or acquisition timeouts must not be converted into successful verification results. A live-conformance failure therefore may identify either a verification regression or the inability to acquire required public evidence and should be investigated accordingly.

A release also requires the package build and external-consumer checks described in the repository release process.
