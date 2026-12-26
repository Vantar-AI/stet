// Since 0.30 (RECEIPTS.md, "Argument rules", certified_agent): before a call that names another agent, such as the seller
// of an order, look up the certificate of that agent. The model cannot skip it: the mandate asks for it, and the gateway
// or stet act check looks. The rules themselves (argrules.ts) read no registry; they get what this file found.
// SECURITY CODE: fail closed. An agent that is not in the result does not pass the rule.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { MandateDoc } from "./act";
import { agentsToCheck, type Peer, type Peers } from "./argrules";
import { stetDir } from "./config";
import { sha } from "./keys";
import { certStatus, STATUS_TOTAL_MS, statusMaxAge, UNKNOWN_STATUS, type CertStatusOptions } from "./killswitch";
import { chosenRegistry } from "./registry";
import { writeInside } from "./safefs";

/** One call names one seller, or a few. More than this in one call are not looked up, and then they do not pass. */
export const MAX_AGENTS = 10;

/**
 * Since when this folder sees the certificate of `id` in this state (good with its level, or why not). A person approves
 * what the question said: an approval from before a change, such as a revocation, does not count for it (approval.ts).
 * A file that cannot be read counts as a change. It cannot be written: every look is a change, so no approval counts.
 */
function seenSince(root: string, registry: string, id: string, state: string): string {
  const file = join(stetDir(root), "cache", `agent-${sha(JSON.stringify([registry, id])).slice(0, 16)}.json`);
  const now = new Date().toISOString();
  try {
    const x = JSON.parse(readFileSync(file, "utf8")) as { state?: unknown; since?: unknown };
    if (x.state === state && typeof x.since === "string" && Date.parse(x.since) <= Date.parse(now)) return x.since;
  } catch {
    // no file yet, or a damaged one
  }
  try {
    writeInside(root, file, JSON.stringify({ v: 1, type: "stet-agent-seen", agent: id, state, since: now }) + "\n");
  } catch {
    // the next look says "now" again
  }
  return now;
}

/**
 * The certificates that the mandate's certified_agent rules need for this call, or undefined when it has no such rule.
 * Always from the registry, by agent id: never a file that the other side hands over. All lookups share one time limit.
 * `keep` false (act record): the look is not for a question to a person, so it changes no `since`.
 */
export async function checkPeers(root: string, m: Pick<MandateDoc, "arg_rules">, a: { action: string; args?: Record<string, unknown> }, o: CertStatusOptions = {}, log?: (hint: string) => void, keep = true): Promise<Peers | undefined> {
  const rules = m.arg_rules?.get(a.action);
  const ids = agentsToCheck(rules, a.args);
  if (!ids.length) return undefined;
  const asks = keep && [...rules!.values()].some((r) => r.certified_agent && r.on_fail === "ask");
  const out = new Map<string, Peer>();
  if (ids.length > MAX_AGENTS) {
    for (const id of ids) out.set(id, { ok: false, why: `the call names ${ids.length} agents, at most ${MAX_AGENTS} are looked up`, since: new Date(0).toISOString() }); // never changes
    return out;
  }
  const { registry, offline, maxAge, roots, now, on, net } = o; // not what is about the agent's own certificate
  const until = o.until ?? performance.now() + STATUS_TOTAL_MS;
  const age = statusMaxAge(maxAge).warning; // the other warnings are about the certificate of the other side
  const hints = new Set<string>(age ? [age] : []);
  for (const id of ids) {
    // certStatus does not throw: an error in it is a deny.
    const s = await certStatus(root, id, { registry, offline, maxAge, roots, now, on, net, until, peer: id, counterpart: true });
    if (s.operator_hint) hints.add(s.operator_hint);
    const p: Peer = { ok: s.ok, level: s.level, why: s.why };
    // What was seen before and is final (revoked) stays the same state when the registry does not answer now.
    const final = s.reasons.filter((x) => !UNKNOWN_STATUS.includes(x));
    const state = s.ok ? `good ${s.serial} ${s.level}` : `${[...final, ...(final.length ? [] : s.reasons)].sort().join(" ")} ${s.serial ?? ""}`;
    out.set(id, asks ? { ...p, since: seenSince(root, chosenRegistry(registry), id, state) } : p);
  }
  for (const h of hints) log?.(h);
  return out;
}
