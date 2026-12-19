/**
 * Browser-safe Ingest verification entry ("./ingest").
 * Imports no node:* module and no policy, execution or HCS-standards module. Local ledger
 * decryption uses WebCrypto (globalThis.crypto.subtle).
 */

export type { AuthProviderV1, CoreAuthorizationMaterialV1, CoreAuthorizationRequestV1 } from "./auth/authProviderV1.js";
export { AuthProviderContractErrorV1, createStaticBearerAuthProviderV1 } from "./auth/authProviderV1.js";
export type { VerificationIntent, VerificationReport } from "./contracts/verification.js";
export type { LedgerDecryptV1Result, LedgerMessageV1, LedgerMessageV1Parse } from "./profiles/ingest/ledgerDecryptV1.js";
export { decryptLedgerMessageV1, parseLedgerMessageV1 } from "./profiles/ingest/ledgerDecryptV1.js";
export type { CoreAnchorHashBasisV1, CorePayloadCommitmentV1, MerkleAnchorEnvelopeV2, MerkleAnchorEnvelopeV2Parse }
  from "./profiles/ingest/payloadAnchorV1.js";

export {
  CORE_HASH_LIMITS_V1, CORE_IGNORE_HASH_KEYS_V1, 
  canonicalEnvelopeV1, computeCoreAnchorHashV1, computeCorePayloadCommitmentV1, computeEnvelopePayloadHashV1,
  coreCanonicalStringifyV1, MERKLE_ANCHOR_ENVELOPE_SCHEMA, MERKLE_ANCHOR_ENVELOPE_VERSION,parseMerkleAnchorEnvelopeV2,
} from "./profiles/ingest/payloadAnchorV1.js";
export type { IngestV1SourceInput, IngestV1SourceMaterial, IngestV1SourceResult } from "./profiles/ingest/sourceV1.js";
export { verifyIngestV1Sources } from "./profiles/ingest/sourceV1.js";
export type { IngestV1BundleComputed, IngestV1Mismatch, IngestV1ReceiptComputed, IngestV1Result }
  from "./profiles/ingest/v1.js";
export { verifyIngestV1Bundle, verifyIngestV1Pair, verifyIngestV1Receipt } from "./profiles/ingest/v1.js";
export type { PortableVerificationReportV1, PortableVerificationReportV1Input } from "./reports/portableV1.js";
export { 
  computePortableVerificationReportDigestV1, createPortableVerificationReportV1,PORTABLE_VERIFICATION_REPORT_SCHEMA_VERSION } from "./reports/portableV1.js";
export type { PortableVerificationReportValidationV1 } from "./reports/validationV1.js";
export { validatePortableVerificationReportV1 } from "./reports/validationV1.js";
export type { AuthorizedHcsObservationsV1Config, AuthorizedHcsObservationsV1Input,
  AuthorizedHcsObservationsV1Result } from "./resolvers/authorizedObservationV1.js";
export type { AuthorizedAnchorRequestV1, AuthorizedAnchorRequestV1Request, AuthorizedAnchorRequestV1Result }
  from "./resolvers/coreAnchorRequestV1.js";
export { resolveAuthorizedAnchorRequestV1 } from "./resolvers/coreAnchorRequestV1.js";
export type { AuthorizedHcsEvidenceV1, AuthorizedHcsEvidenceV1Request, AuthorizedHcsEvidenceV1Result,
  CoreAuthorizedV1Config } from "./resolvers/coreAuthorizedV1.js";
export type { HederaMessageLocatorV1, HederaMessageObservationV1, HederaMirrorV1Config } from "./resolvers/hederaMirrorV1.js";
export { resolveHederaMessageV1 } from "./resolvers/hederaMirrorV1.js";
export type { AuthorizedIngestHcsReferenceV1, AuthorizedIngestReceiptV1Result, AuthorizedIngestTriangulationV1Config,
  AuthorizedIngestTriangulationV1Input, AuthorizedIngestTriangulationV1Result } from "./triangulation/authorizedIngestV1.js";
export { parseAuthorizedIngestReceiptV1, triangulateAuthorizedIngestV1 } from "./triangulation/authorizedIngestV1.js";
export type { IngestLedgerDecryptV1Input, IngestPayloadAnchorV1Input, IngestPayloadAnchorV1Result,
  IngestPayloadAnchorV1Summary } from "./triangulation/ingestPayloadAnchorV1.js";
export { evaluateIngestPayloadAnchorV1, INGEST_PAYLOAD_ANCHOR_CHECKS, INGEST_PAYLOAD_ANCHOR_PROFILE }
  from "./triangulation/ingestPayloadAnchorV1.js";
export type { IngestV1IntentInput } from "./verification/sourceIntentV1.js";
export { verifyIngestV1WithIntent } from "./verification/sourceIntentV1.js";
