# Verification semantics

The verifier separates evidence findings, cross-source consistency and relying-party decisions. These layers are related but are not interchangeable.

## Finding outcomes

Every supported verification check has one of five normalized outcomes:

- `pass` — the available evidence satisfies the exact check.
- `fail` — the verifier demonstrated a contradiction or violation of an explicit requirement.
- `indeterminate` — the check could not be established because required evidence or an external observation was unavailable.
- `unsupported` — the requested material or operation is outside the verifier's supported contract or bounded implementation.
- `skipped` — the check was intentionally not applicable or not requested in the selected workflow.

Missing evidence and service outages are not contradictions and therefore must not be converted into `fail` unless an explicit requirement itself is violated.

## Triangulation

Cross-source relationship states are:

- `consistent` — the compared independently acquired facts agree for all required comparisons;
- `conflict` — at least one required comparison demonstrates a contradiction;
- `incomplete` — the relationship cannot be fully established because required observations are missing, indeterminate or unsupported.

The aggregate consistency of a triangulation result uses the same values plus one more:

- `source_failed` — a local source check failed (for example a source mismatch or a bundle, receipt-binding, subject or expected-commitment check) while no independent observation contradicts another.

`conflict` is reserved for contradictions between independent observations: a relationship conflict, a failed `triangulation.*` finding, a Hedera Mirror conflict, or an invalid or conflicting registry event or receipt. A failed source check never becomes `conflict` by itself. Precedence is `conflict` > `source_failed` > `incomplete` > `consistent`, so source findings are still reported alongside a conflict, and unavailable or denied evidence is `incomplete`, never `consistent` and never `conflict`. A single relationship is never `source_failed`.

In public execution triangulation a Hedera Mirror conflict always makes the aggregate `conflict`, even when the local execution check also failed. The result's `reason_code` is then the Mirror reason code; `EXECUTION_COMPARISON_CONFLICT` marks a comparison conflict, and `EXECUTION_SOURCE_VERIFICATION_FAILED` marks a failed local execution check with no contradiction (its `status` is the Mirror status, for example `resolved`).

A source verifier error (for example unreadable or non-canonical source material) is raised to the caller; no aggregate is produced.

Consistency is not factual truth. It means the compared evidence sources agree on the supported facts that were actually checked.

## Policy decisions

Policy decisions are separate from verification findings:

- `allow` — all requirements selected by the relying party are satisfied under the policy.
- `deny` — a required condition is contradicted or the policy otherwise requires denial.
- `review` — the evidence is unresolved under a policy that delegates unresolved cases for review.

A source failure and a contradiction both fail closed, with distinct reason codes. A code that names a conflict (`POLICY_PUBLIC_EVIDENCE_CONFLICT`, `POLICY_AUTHORIZED_EVIDENCE_CONFLICT`, `POLICY_VERIFICATION_CONFLICT`) always means a contradiction. A source failure gives `POLICY_PUBLIC_EVIDENCE_SOURCE_FAILED`, `POLICY_AUTHORIZED_EVIDENCE_SOURCE_FAILED` or `POLICY_SOURCE_VERIFICATION_FAILED` (requirement `verification.source`). A failed finding counts as a contradiction when its check is `triangulation.*`, or `standards.reference.<n>` or `standards.references_resolved` in an `independent_standards` report; the locally recomputed `standards.reference_summary` is a source failure.

Verification intent and policy must be controlled by the relying party. An untrusted receipt, bundle, execution record or standards projection cannot define its own sufficient acceptance threshold.

## Assurance

The current policy assurance dimension is `mirror_corroboration`. It means the relevant supported fact was independently observed through the SDK's Hedera Mirror resolver path. It does not mean that the SDK authenticated Hedera consensus signatures or established control of an account, DID or publisher key.

The SDK also performs deterministic integrity and binding checks where the underlying contract supports recomputation. Those checks are represented through findings rather than being silently promoted into a broader authentication claim.

## Supported standards interpretation

The standards path supports pinned verification behavior for HCS-1, HCS-2, HCS-11, HCS-13, HCS-14 and HCS-26 as exposed by the SDK. Standards registration or profile publication is evidence of the declared record and its supported integrity relationships; it is not evidence that associated software executed, that a publisher currently controls a key, or that a claim is factually true.

HCS-26 verification resolves the selected historical discovery/version path, verifies the canonical manifest, and verifies integrity for the manifest-declared HCS-1 files within the SDK's resource bounds.

## Portable reports

`va.portable-verification-report.v1` is a deterministic, digest-bound representation of a verification result and its supported context. Validating a saved portable report checks its structure and internal digests. It does not recompute the underlying evidence and does not authenticate the report's origin.

Portable reports do not record the release that produced them. Validation therefore accepts every aggregate that an earlier release could emit or accept: reports saved before `source_failed` existed label an authorized Dataset or public source failure as `conflict`, or (for authorized Dataset and Ingest reports from earlier releases that ignored source findings in the aggregate) `consistent` or `incomplete`, and they remain valid. `source_failed` is accepted only where the current rule derives it.

Validation discloses which rule applied without changing the report or its validity. For a valid `public_triangulation`, `execution_triangulation` or authorized Dataset or Ingest report, the validation result carries `aggregate_interpretation`:

- `recorded`: the aggregate the report records;
- `current`: the aggregate the current rules derive from the same report;
- `legacy_rule_applied`: `true` only when the two differ, that is, when the recorded label is valid only under an earlier release's rule.

For example, a saved authorized Dataset report that labels a source failure `conflict` validates with `recorded: "conflict"`, `current: "source_failed"`, `legacy_rule_applied: true`. `current` differs from `recorded` only in the stricter direction (a contradiction is `conflict`, a source failure is `source_failed`, and `consistent` with a required source check present but not established is `incomplete`), so an earlier label never makes a report look more complete. Policy evaluation uses `current`. The field is omitted for other report kinds and for invalid reports. The field is not part of the report schema or its digest.

Accordingly, a saved report cannot elevate itself into an SDK-authenticated `allow` decision. Fresh verification with independently supplied intent and policy is required when a relying party needs an SDK-computed decision over the underlying evidence.

## Authentication boundary

Authentication determines which private evidence the verifier may acquire. It does not determine whether that evidence verifies.

Vera Anchor Core remains authoritative for authentication, tenant authorization, and permitted private-evidence retrieval. The verifier does not reproduce Core access-control logic.

When Core performs service-assisted decryption, the returned plaintext remains untrusted evidence. The SDK independently recomputes every supported Dataset or Ingest check rather than treating Core authorization, `verified` fields, hash-match fields, or other server assertions as verification proof.

Authenticated evidence retains explicit `authorized_service` provenance. That provenance is not itself an integrity or assurance result.

Where supported, the verifier separately resolves the selected Hedera message through its Mirror path and compares independently acquired message commitments with the Core-provided message binding.

Accordingly, authenticated acquisition does not by itself establish:

- Hedera consensus-signature authentication;
- DID-controller or publisher-key authentication;
- historical ownership of an account;
- factual truth of the verified content;
- independent cryptographic proof that service-assisted plaintext decryption corresponds to a particular publication ciphertext.

These properties require separate explicit evidence or assurance. They must not be inferred from successful authorization, decryption, integrity checks, or Mirror corroboration.
