/**
 * Resolution states that contradict the evidence. Only well-formed evidence that
 * contradicts the request or another observation is a contradiction; malformed,
 * unusable or unavailable evidence never is. The builders, validation's current
 * interpretation and policy all use these predicates.
 *
 * - The message Mirror resolver and the Dataset and Ingest profiles report malformed
 *   input as `unavailable`; their `conflict` is a contradiction. A saved report that
 *   records Mirror or profile `invalid` was built from malformed input.
 * - An authorized Core read is `invalid` only for a locator, disclosure or network
 *   mismatch. A saved report does not record why, so `invalid` stays a contradiction.
 * - The Explorer resolvers report malformed responses as `unavailable`. A saved public
 *   `invalid` cannot be told apart from a mismatch, so it stays a contradiction.
 * @internal
 */

/** @internal Public triangulation: public record, publication disclosure or Mirror. */
export function publicResolutionContradictionV1(
  resolution: Readonly<Record<string, unknown>>,
): boolean {
  return (
    resolution.public_record === "conflict" ||
    resolution.public_record === "invalid" ||
    resolution.publication_disclosure === "conflict" ||
    resolution.publication_disclosure === "invalid" ||
    resolution.hedera_mirror === "conflict"
  );
}

/** @internal Authorized triangulation: authorized Core read, Mirror, or the private profile record. */
export function authorizedResolutionContradictionV1(
  resolution: Readonly<Record<string, unknown>>,
  profileStatus: unknown,
): boolean {
  return (
    resolution.authorized_core === "invalid" ||
    resolution.hedera_mirror === "conflict" ||
    profileStatus === "conflict"
  );
}

/**
 * @internal Resolved execution triangulation: a Mirror conflict only. The execution
 * Mirror resolver reports a malformed response as `invalid`, which leaves the
 * evidence unestablished (incomplete), never contradicted.
 */
export function executionMirrorContradictionV1(mirrorStatus: unknown): boolean {
  return mirrorStatus === "conflict";
}
