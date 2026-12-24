// TEST ONLY (test/web-verifier.test.ts): the same bundle pipeline as verify.ts, but it exports the inner
// functions so the tests can give them the test root and compare them with the Node build. Never shipped.
import "./prelude";
export { verifyCert } from "../agentcert";
export { verifyDocument, verifyTarget } from "../agentverify";
export { verifyWith, verifySealed, keyFingerprint, samePublicKey } from "../keys";
export { verifyText, verifyLookup } from "./verify";
export { applyDisclosures } from "../disclose";
export { Buffer as BundleBuffer } from "./buffer";
export { answers } from "./verify";
