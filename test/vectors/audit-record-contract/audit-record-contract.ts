// NOT the upstream file. Stet's adapter, written for Stet (MIT), not copied from upstream.
//
// The upstream vector set (vectors.ts and run.ts in this folder, copied unchanged from
// notboatanchor/audit-record-contract at ddead4dca28e736012d70b669b9ef80c37cceaee, Apache-2.0, see LICENSE and
// NOTICE here) imports its verifier from './audit-record-contract.ts'. Upstream that is the reference verifier.
// Here the same import resolves to Stet's own implementation in src/auditrecord.ts, so the 30 vectors run against
// Stet's canonicalizer and verifier. The reference verifier is not included in this repository.
export {
  type AuditRecord,
  type AttestationManifest,
  type CheckResult,
  canonicalPreimage,
  computeEventHash,
  validateSkeleton,
  validateExtensions,
  verifyChainSegment,
  verifyRecordHash,
  validateManifest,
} from "../../../src/auditrecord";
