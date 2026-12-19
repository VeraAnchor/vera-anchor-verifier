/**
 * Resolution states that contradict the evidence. Since 0.4.0 the triangulation
 * aggregate is `conflict` for each of them, in the builders, in validation's
 * current interpretation and in policy alike. An `invalid` public record,
 * publication disclosure or authorized Core read is evidence that cannot describe
 * the requested subject. The message Mirror resolver reports a malformed or failed
 * response as `unavailable`, never `invalid`; its `invalid` means the evidence's own
 * transaction reference is malformed, and its `conflict` means well-formed Mirror
 * data contradicts the evidence.
 * @internal
 */
const contradicts = (status: unknown) =>
  status === "conflict" || status === "invalid";

/** @internal Public triangulation: public record, publication disclosure or Mirror. */
export function publicResolutionContradictionV1(
  resolution: Readonly<Record<string, unknown>>,
): boolean {
  return (
    contradicts(resolution.public_record) ||
    contradicts(resolution.publication_disclosure) ||
    contradicts(resolution.hedera_mirror)
  );
}

/** @internal Authorized triangulation: authorized Core read, Mirror, or the private profile record. */
export function authorizedResolutionContradictionV1(
  resolution: Readonly<Record<string, unknown>>,
  profileStatus: unknown,
): boolean {
  return (
    resolution.authorized_core === "invalid" ||
    contradicts(resolution.hedera_mirror) ||
    contradicts(profileStatus)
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
