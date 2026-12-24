// Trust pages (PAGES.md) for a page server and for the browser of a reader: the same checks as `stet agent verify`,
// without files and without network. A server reads the documents itself and passes them in.
import "./prelude";
export * from "../page";
export { esc, clean } from "../show";
export { parseStrictJson } from "../strict-json";
export { ANSWER_LABEL, SOURCE_LABEL } from "../answers";
export { EVIDENCE_DOMAIN_RE, statementUrl, keysUrl, statementSha, statementShapeProblems, keysDocProblems, registrableDomain } from "../evidence";
export { wbaDirectoryUrl } from "../wba";
export { certSha } from "../agentcert";
export { keyFingerprint, sha } from "../keys";
export { SERIAL_RE } from "../issuer";
export { PINNED_ROOTS, DEFAULT_REGISTRY } from "../trust";
export const STET_VERSION = "__STET_VERSION__";
