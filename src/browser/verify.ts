// Web verifier entry (vantar.xyz/stet/verify). Same checks as `stet agent verify`: it calls the CLI's
// verifyDocument / verifyTarget with the pinned roots and the public registry. Nothing is sent anywhere
// except reads of the public registry (and, like the CLI, the operator domain's well-known files).
import "./prelude";
import { verifyDocument, verifyTarget, type AgentVerifyReport } from "../agentverify";
import { AGENT_ID_RE } from "../agentcert";
import { SERIAL_RE } from "../issuer";
import { DEFAULT_REGISTRY, PINNED_ROOTS } from "../trust";

export const STET_VERSION = "__STET_VERSION__";

const opts = () => ({ registry: DEFAULT_REGISTRY, roots: { roots: [...PINNED_ROOTS], source: "pinned" as const } });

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
