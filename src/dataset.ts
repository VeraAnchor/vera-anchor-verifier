/**
 * Browser-safe Dataset verification entry ("./dataset").
 * Imports no node:* module and no policy, execution or HCS-standards module.
 */
export { verifyDatasetV1WithIntent } from "./verification/sourceIntentV1.js";
export type { DatasetV1IntentInput } from "./verification/sourceIntentV1.js";
export { verifyDatasetV1Sources } from "./profiles/dataset/sourceV1.js";
export type {
  DatasetV1SourceInput,
  DatasetV1SourceResult,
} from "./profiles/dataset/sourceV1.js";
export { triangulateAuthorizedDatasetV1 } from "./triangulation/authorizedDatasetV1.js";
export type {
  AuthorizedDatasetHcsReferenceV1,
  AuthorizedDatasetTriangulationV1Config,
  AuthorizedDatasetTriangulationV1Input,
  AuthorizedDatasetTriangulationV1Result,
} from "./triangulation/authorizedDatasetV1.js";

export {
  AuthProviderContractErrorV1,
  createStaticBearerAuthProviderV1,
} from "./auth/authProviderV1.js";
export type {
  AuthProviderV1,
  CoreAuthorizationMaterialV1,
  CoreAuthorizationRequestV1,
} from "./auth/authProviderV1.js";
export type {
  AuthorizedHcsEvidenceV1,
  AuthorizedHcsEvidenceV1Request,
  AuthorizedHcsEvidenceV1Result,
  CoreAuthorizedV1Config,
} from "./resolvers/coreAuthorizedV1.js";
export type {
  AuthorizedHcsObservationsV1Config,
  AuthorizedHcsObservationsV1Input,
  AuthorizedHcsObservationsV1Result,
} from "./resolvers/authorizedObservationV1.js";

export {
  resolveHederaMessageV1,
  resolveHederaPublicationV1,
} from "./resolvers/hederaMirrorV1.js";
export type {
  HederaMessageLocatorV1,
  HederaMessageObservationV1,
  HederaMirrorV1Config,
  HederaPublicationObservationV1,
} from "./resolvers/hederaMirrorV1.js";

export {
  PORTABLE_VERIFICATION_REPORT_SCHEMA_VERSION,
  createPortableVerificationReportV1,
  computePortableVerificationReportDigestV1,
} from "./reports/portableV1.js";
export type {
  PortableVerificationReportV1,
  PortableVerificationReportV1Input,
} from "./reports/portableV1.js";
export { validatePortableVerificationReportV1 } from "./reports/validationV1.js";
export {
  DATASET_RECONSTRUCTION_CONTEXT_VERSION,
  computeDatasetReconstructionContextDigestV1,
} from "./reports/datasetReconstructionContextV1.js";
export type {
  DatasetReconstructionContextV1,
  DatasetReconstructionContextUseV1,
  PortableDatasetReconstructionContextV1,
} from "./reports/datasetReconstructionContextV1.js";
export type { PortableVerificationReportValidationV1 } from "./reports/validationV1.js";

export type {
  SourceV1File,
  SourceV1Limits,
  SourceV1Mismatch,
} from "./profiles/sourceV1Helpers.js";
export type { ByteChunkSource } from "./crypto/streamSha3.js";
export type {
  VerificationIntent,
  VerificationReport,
} from "./contracts/verification.js";
export {
  verifyDatasetV1Bundle,
  verifyDatasetV1Receipt,
} from "./profiles/dataset/v1.js";
export type {
  DatasetV1BundleComputed,
  DatasetV1Mismatch,
  DatasetV1ReceiptComputed,
  DatasetV1VerificationResult,
} from "./profiles/dataset/v1.js";
