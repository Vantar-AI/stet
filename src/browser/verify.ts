// Web verifier entry (vantar.xyz/stet/verify). Same checks as `stet agent verify`: it calls the CLI's
// verifyDocument / verifyTarget with the pinned roots and the public registry. The certificate is not sent
// anywhere. The page reads the public registry; for a certificate whose signature and issuer hold, it also
// reads the operator domain's list and Web Bot Auth keys, like the CLI (a forged one makes no such fetch).
import "./prelude";
import { verifyDocument, verifyTarget, type AgentVerifyReport } from "../agentverify";
import { AGENT_ID_RE } from "../agentcert";
import { SERIAL_RE } from "../issuer";
import { DEFAULT_REGISTRY, PINNED_ROOTS } from "../trust";

export const STET_VERSION = "__STET_VERSION__";

const opts = () => ({ registry: DEFAULT_REGISTRY, roots: { roots: [...PINNED_ROOTS], source: "pinned" as const }, noFiles: true });

/** Check pasted JSON: a certificate, a registry record { certificate }, or a presentation. */
export async function verifyText(text: string): Promise<AgentVerifyReport> {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error("this is not JSON: paste the certificate file as it is");
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error("this is not a certificate: expected a JSON object");
  return verifyDocument(doc, opts());
}

/** Look up a serial (sac_YYYY_NNNNNN) or an agent id (agent:<domain>/<name>) in the public registry. */
export async function verifyLookup(input: string): Promise<AgentVerifyReport> {
  const t = input.trim();
  if (!SERIAL_RE.test(t) && !AGENT_ID_RE.test(t)) throw new Error("enter a serial (sac_2026_000001) or an agent id (agent:example.com/name)");
  return verifyTarget(t, opts());
}

// The page loads this file with <script type="module" integrity=...> and calls window.StetVerify.
// Not writable, not configurable: if something on the page already took the name, this throws and the page
// shows "the checker did not start" instead of calling a stand-in (review S-005).
Object.defineProperty(globalThis, "StetVerify", { value: Object.freeze({ STET_VERSION, verifyText, verifyLookup }), writable: false, configurable: false, enumerable: false });
