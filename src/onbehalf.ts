// On behalf of another agent (RECEIPTS.md, "On behalf of another agent", since 0.15): in a swarm, an authorised agent
// may run a tool for a peer that is not authorised ("help peer"). The mandate says if this agent may act for another
// agent (on_behalf), the receipt names the requester, and a requester may sign its request with its receipt key.
// SECURITY CODE: the checks here decide whether a call made for another agent may run. Fail closed.
import { randomBytes } from "node:crypto";
import { AMOUNT_RE } from "./bounds";
import { keyFingerprint, publicPemOf, signWith, verifyWith, type SigningKey } from "./keys";

export type OnBehalfMode = "deny" | "own_mandate" | "both";
export const ON_BEHALF_MODES: OnBehalfMode[] = ["deny", "own_mandate", "both"];
/**
 * Per action only: signed_only. The action runs only for a valid signed request from a Stet certified requester whose
 * mandate allows it (as both with on_behalf_requires_signature), or with a person's signed approval. A plain call (no
 * requester named) becomes ask. This binds an agent that hides the requester too.
 */
export type ActionMode = OnBehalfMode | "signed_only";
export const ACTION_MODES: ActionMode[] = [...ON_BEHALF_MODES, "signed_only"];

/** The mandate's on_behalf fields. Absent from a mandate: no requester concept (as before 0.15). */
export interface OnBehalfPolicy {
  on_behalf: OnBehalfMode;
  on_behalf_actions?: Record<string, ActionMode>;
  on_behalf_requires_signature?: true;
}

const ACTION_RE = /^[^\s]{1,128}$/;

/**
 * The on_behalf fields of a mandate (or a certificate's mandate summary). undefined when none is set; throws when
 * they are malformed or ambiguous (never a silent fallback).
 */
export function parseOnBehalf(d: Record<string, unknown>, where = "mandate"): OnBehalfPolicy | undefined {
  const mode = d.on_behalf;
  const actions = d.on_behalf_actions;
  const sig = d.on_behalf_requires_signature;
  if (mode === undefined && actions === undefined && sig === undefined) return undefined;
  if (mode === undefined) throw new Error(`${where}: on_behalf_actions and on_behalf_requires_signature need on_behalf (deny, own_mandate or both)`);
  if (typeof mode !== "string" || !ON_BEHALF_MODES.includes(mode as OnBehalfMode)) throw new Error(`${where}: on_behalf must be deny, own_mandate or both`);
  const out: OnBehalfPolicy = { on_behalf: mode as OnBehalfMode };
  if (actions !== undefined) {
    if (!actions || typeof actions !== "object" || Array.isArray(actions)) throw new Error(`${where}: on_behalf_actions must be an object { "<action>": "deny" | "own_mandate" | "both" | "signed_only" }`);
    const map: Record<string, ActionMode> = {};
    for (const [k, v] of Object.entries(actions as Record<string, unknown>)) {
      if (!ACTION_RE.test(k)) throw new Error(`${where}: on_behalf_actions: bad action name ${JSON.stringify(k)}`);
      if (typeof v !== "string" || !ACTION_MODES.includes(v as ActionMode)) throw new Error(`${where}: on_behalf_actions.${k} must be deny, own_mandate, both or signed_only`);
      map[k] = v as ActionMode;
    }
    out.on_behalf_actions = map;
    // signed_only lets a plain call run only with a person's signed approval: without approvers, a typed name would do.
    if (Object.values(map).includes("signed_only") && !(Array.isArray(d.approvers) && d.approvers.length > 0)) throw new Error(`${where}: signed_only in on_behalf_actions needs approvers (who may sign the approval for a plain call)`);
  }
  if (sig !== undefined) {
    if (sig !== true) throw new Error(`${where}: on_behalf_requires_signature must be true or left out`);
    // A signature for calls that are never allowed would only confuse the reader of the mandate.
    if (mode === "deny" && !Object.values(out.on_behalf_actions ?? {}).some((m) => m !== "deny")) throw new Error(`${where}: on_behalf_requires_signature with on_behalf deny (and no action that allows it) has no effect: remove it`);
    out.on_behalf_requires_signature = true;
  }
  return out;
}

/** The mode for one action: its on_behalf_actions entry, else on_behalf. */
export const modeFor = (p: OnBehalfPolicy, action: string): ActionMode =>
  p.on_behalf_actions && Object.prototype.hasOwnProperty.call(p.on_behalf_actions, action) ? p.on_behalf_actions[action]! : p.on_behalf;

/** True when the mandate (or summary) marks the action signed_only. */
export const isSignedOnly = (m: { on_behalf_actions?: Record<string, ActionMode> } | undefined, action: string): boolean =>
  !!m?.on_behalf_actions && Object.prototype.hasOwnProperty.call(m.on_behalf_actions, action) && m.on_behalf_actions[action] === "signed_only";

// ---------- the signed request ----------

/** A requester's signed request for one call by another agent (`stet-on-behalf-request` v1). */
export interface OnBehalfRequest {
  type: "stet-on-behalf-request";
  v: 1;
  requester: string; // agent:<domain>/<name> that asks
  agent: string; // the agent that makes the call (the caller)
  action: string;
  args_sha256: string;
  amount?: string; // both or neither; when set, the call must have the same amount and currency (exact strings)
  currency?: string;
  executor_key_sha256: string; // sha256 of the key that signs the call's receipt (the caller's receipt key or gateway key)
  issued_at: string;
  nonce: string;
  key_sha256: string; // sha256 of the requester's receipt key (SPKI DER)
  sig: string;
}

export const REQUEST_MAX_AGE_MS = 5 * 60 * 1000; // a request is good for 5 minutes after issued_at
export const REQUEST_SKEW_MS = 60 * 1000; // issued_at may be this much after the call (clocks differ)
export const AGENT_RE = /^(?=.{1,324}$)agent:([a-z0-9-]+(?:\.[a-z0-9-]+)+)\/([a-z0-9][a-z0-9._-]{0,63})$/;
const MAX_SIG = 512; // base64 of an Ed25519 or P-256 signature: at most 96 characters
const HEX64 = /^[0-9a-f]{64}$/;
const NONCE_RE = /^[0-9a-f]{32}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const KEYS = ["type", "v", "requester", "agent", "action", "args_sha256", "amount", "currency", "executor_key_sha256", "issued_at", "nonce", "key_sha256", "sig"];
const REQUIRED = ["requester", "agent", "action", "args_sha256", "executor_key_sha256", "issued_at", "nonce", "key_sha256", "sig"];
const CURRENCY_RE = /^[A-Z]{3}$/;

/** The requester signs one call with its receipt key (the folder key of the requester's folder). */
export function makeOnBehalfRequest(priv: SigningKey, i: { requester: string; agent: string; action: string; argsSha256: string; executorKeySha256: string; amount?: string; currency?: string }, now = new Date()): OnBehalfRequest {
  if (!AGENT_RE.test(i.requester)) throw new Error("--requester must be agent:<domain>/<name>");
  if (!AGENT_RE.test(i.agent)) throw new Error("--agent must be agent:<domain>/<name> (the agent that makes the call)");
  if (i.requester === i.agent) throw new Error("the requester and the agent are the same: an agent does not act on behalf of itself");
  if (!i.action || !ACTION_RE.test(i.action)) throw new Error("--action is required");
  if (!HEX64.test(i.argsSha256 ?? "")) throw new Error("the arguments are required (--args-file or --args-sha256): the request binds them");
  if (!HEX64.test(i.executorKeySha256 ?? "")) throw new Error("--executor-key is required: the public key (or certificate) of the agent or gateway that runs the call");
  if (i.amount !== undefined && !AMOUNT_RE.test(i.amount)) throw new Error("--amount must be a decimal like 480.00");
  if (i.currency !== undefined && !CURRENCY_RE.test(i.currency)) throw new Error("--currency must be an ISO 4217 code like USD");
  if ((i.amount === undefined) !== (i.currency === undefined)) throw new Error("--amount and --currency go together");
  const body: Omit<OnBehalfRequest, "sig"> = {
    type: "stet-on-behalf-request",
    v: 1,
    requester: i.requester,
    agent: i.agent,
    action: i.action,
    args_sha256: i.argsSha256,
    ...(i.amount !== undefined ? { amount: i.amount, currency: i.currency } : {}),
    executor_key_sha256: i.executorKeySha256,
    issued_at: now.toISOString(),
    nonce: randomBytes(16).toString("hex"),
    key_sha256: keyFingerprint(publicPemOf(priv)),
  };
  return { ...body, sig: signWith(priv, body) };
}

/** Problems with the request's own fields. Never throws. */
export function requestShapeProblems(a: unknown): string[] {
  if (!a || typeof a !== "object" || Array.isArray(a)) return ["not a JSON object"];
  const x = a as Record<string, unknown>;
  const p: string[] = [];
  // Named in the log and in the answer: the first five, cut (since 0.24).
  const extra = Object.keys(x).filter((k) => !KEYS.includes(k));
  for (const k of extra.slice(0, 5)) p.push(`unknown field ${k.slice(0, 60)}`);
  if (extra.length > 5) p.push(`${extra.length - 5} more unknown fields`);
  if (x.type !== "stet-on-behalf-request" || x.v !== 1) p.push("not a stet-on-behalf-request v1");
  for (const k of REQUIRED) if (typeof x[k] !== "string") p.push(`missing ${k}`);
  if (x.amount !== undefined && (typeof x.amount !== "string" || !AMOUNT_RE.test(x.amount))) p.push("amount must be a decimal string");
  if (x.currency !== undefined && (typeof x.currency !== "string" || !CURRENCY_RE.test(x.currency))) p.push("currency must be an ISO 4217 code");
  if ((x.amount === undefined) !== (x.currency === undefined)) p.push("amount and currency go together");
  if (typeof x.executor_key_sha256 === "string" && !HEX64.test(x.executor_key_sha256)) p.push("executor_key_sha256 must be a sha256 hex digest");
  if (typeof x.requester === "string" && !AGENT_RE.test(x.requester)) p.push("requester must be agent:<domain>/<name>");
  if (typeof x.agent === "string" && !AGENT_RE.test(x.agent)) p.push("agent must be agent:<domain>/<name>");
  // Since 0.24 the two fields without a fixed form have the length that makeOnBehalfRequest can give them.
  if (typeof x.action === "string" && !ACTION_RE.test(x.action)) p.push("action must be 1 to 128 characters without spaces");
  if (typeof x.sig === "string" && x.sig.length > MAX_SIG) p.push("sig is too long");
  if (typeof x.args_sha256 === "string" && !HEX64.test(x.args_sha256)) p.push("args_sha256 must be a sha256 hex digest");
  if (typeof x.key_sha256 === "string" && !HEX64.test(x.key_sha256)) p.push("key_sha256 must be a sha256 hex digest");
  if (typeof x.nonce === "string" && !NONCE_RE.test(x.nonce)) p.push("nonce must be 32 hex characters");
  if (typeof x.issued_at === "string" && (!ISO_RE.test(x.issued_at) || Number.isNaN(Date.parse(x.issued_at)))) p.push("issued_at must be an ISO time in UTC");
  return p;
}

/** What the call says. A request must match it field by field. */
export interface RequestExpect {
  requester: string;
  agent: string;
  action: string;
  args_sha256?: string;
  amount?: string;
  currency?: string;
  executor_key_sha256?: string; // the key that signs (or will sign) this call's receipt; undefined: cannot be checked
  at: string; // ISO time of the call (the check time; for a receipt: started_at, else ts)
}

export const NO_REQUESTER_KEY = "the requester's key is not known: give the requester's certificate";

/**
 * All reasons why `a` is not a valid request for the call `exp`, signed by `requesterKey` (the requester's
 * certificate's receipt key). Empty means valid. Does not check nonce reuse (that needs the log). Never throws.
 */
export function requestProblems(a: unknown, exp: RequestExpect, requesterKey: string | undefined): string[] {
  const p = requestShapeProblems(a);
  if (p.length) return p;
  const x = a as OnBehalfRequest;
  if (x.requester !== exp.requester) p.push(`requester: the request is from ${x.requester}, the call is for ${exp.requester}`);
  if (x.agent !== exp.agent) p.push(`agent: the request is for ${x.agent}, the call is by ${exp.agent}`);
  if (x.action !== exp.action) p.push(`action: the request is for ${x.action}, the call is ${exp.action}`);
  if (exp.args_sha256 === undefined) p.push("args_sha256: the call has no argument hash, so the request cannot be matched (pass --args-file or --args-sha256)");
  else if (x.args_sha256 !== exp.args_sha256) p.push("args_sha256: the request is for other arguments");
  const money = (amount?: string, currency?: string) => (amount === undefined && currency === undefined ? "no amount" : `${amount ?? "?"} ${currency ?? "?"}`);
  if (x.amount !== exp.amount || x.currency !== exp.currency) p.push(`amount: the request is for ${money(x.amount, x.currency)}, the call is ${money(exp.amount, exp.currency)}`);
  // One request, one executor: a second folder or gateway with another key cannot run it again.
  if (exp.executor_key_sha256 === undefined) p.push("executor: the key that signs this call's receipt is not known, so the request cannot be matched");
  else if (x.executor_key_sha256 !== exp.executor_key_sha256) p.push("executor: the request is for another executor key (another agent folder or gateway)");
  const at = Date.parse(exp.at);
  const issued = Date.parse(x.issued_at);
  if (Number.isNaN(at)) p.push("the call has no valid time");
  else {
    if (at - issued > REQUEST_MAX_AGE_MS) p.push(`stale: the request was issued at ${x.issued_at}, more than ${REQUEST_MAX_AGE_MS / 60000} minutes before the call (${exp.at})`);
    if (issued - at > REQUEST_SKEW_MS) p.push(`the request (${x.issued_at}) is later than the call (${exp.at})`);
  }
  if (requesterKey === undefined) p.push(NO_REQUESTER_KEY);
  else {
    let fp: string | undefined;
    try {
      fp = keyFingerprint(requesterKey);
    } catch {}
    if (fp !== x.key_sha256) p.push("the request is signed with another key than the receipt key in the requester's certificate");
    else {
      const { sig, ...body } = x;
      if (!verifyWith(requesterKey, body, sig, { allowP256: true })) p.push("bad signature");
    }
  }
  return p;
}
