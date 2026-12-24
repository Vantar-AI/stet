// src/agentcert.ts for tests that issue certificates: the issuer needs the mandate file since 0.24 (F52). buildRequest
// remembers the bytes of each mandate, and issue and renew get the ones that the request names.
import { readFileSync } from "node:fs";
import * as A from "../../src/agentcert";
import { sha } from "../../src/keys";

export * from "../../src/agentcert";

const seen = new Map<string, Buffer>();
/** The mandate of a stored request (test/vectors). */
export function rememberMandate(file: string): void {
  const bytes = readFileSync(file);
  seen.set(sha(bytes), bytes);
}
export function buildRequest(...a: Parameters<typeof A.buildRequest>): A.AgentRequest {
  const req = A.buildRequest(...a);
  rememberMandate(a[1].mandateFile);
  return req;
}
const given = <T extends { mandate?: Buffer }>(req: A.AgentRequest, o: T): T => ({ mandate: seen.get(req?.mandate?.sha256), ...o });
export const issueCert = (req: A.AgentRequest, o: A.IssueOptions) => A.issueCert(req, given(req, o));
export const issueIntoState = (state: string, req: A.AgentRequest, o: Parameters<typeof A.issueIntoState>[2]) => A.issueIntoState(state, req, given(req, o));
export const renewIntoState = (state: string, serial: string, req: A.AgentRequest, o: Parameters<typeof A.renewIntoState>[3]) => A.renewIntoState(state, serial, req, given(req, o));
