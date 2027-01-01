// Signed approvals (RECEIPTS.md, "Signed approvals"): a person signs one tool call with their own key
// before it runs. The `act` receipt carries the full approval, so a verifier checks who approved, not a typed name.
// SECURITY CODE: the checks here decide whether an `ask` action counts as approved.
import { randomBytes, createPublicKey } from "node:crypto";
import { AMOUNT_RE, MAX_NAME, isBounded } from "./bounds";
import { keyFingerprint, publicKeyAlg, publicPemOf, signWith, verifyWith, type SigningKey } from "./keys";
import { clean } from "./show";

export interface Approver {
  id: string; // person:<email>
  key: string; // Ed25519 SPKI PEM
}

export interface Approval {
  type: "stet-approval";
  v: 1;
  agent: string;
  action: string;
  amount?: string;
  currency?: string;
  args_sha256?: string;
  on_behalf_of?: string; // since 0.15: the requester the call runs for; absent = only a call with no requester
  tool?: string; // since 0.24: only a call of this tool
  executor_key_sha256?: string; // since 0.24: only where this key signs the receipt (the gateway key or the folder key)
  reason?: string; // since 0.31: why the person approved, in the person's own words. Signed; no check reads it
  approver: string;
  approved_at: string;
  expires_at: string;
  nonce: string;
  key_sha256: string;
  sig: string;
}

export interface ApprovalInput {
  agent: string;
  action: string;
  amount?: string;
  currency?: string;
  argsSha256?: string;
  onBehalfOf?: string; // since 0.15: the call runs for this agent (stet act approve --for)
  tool?: string; // since 0.24 (stet act approve --tool)
  executorKeySha256?: string; // since 0.24 (stet act approve --executor-key)
  reason?: string; // since 0.31 (stet act approve --reason)
  binds?: ApprovalBind[]; // the mandate's approval_binds: refuse to sign an approval that cannot count
  by: string;
  ttl?: string; // 30s, 15m, 2h; default 15m, at most 24h
}

/** What a receipt (or a call about to be recorded) says. An approval must match it field by field. */
export interface ApprovalExpect {
  agent: string;
  action: string;
  amount?: string;
  currency?: string;
  args_sha256?: string;
  on_behalf_of?: string; // since 0.15: the requester the call runs for, if any
  at: string; // ISO time of the action (the receipt ts)
  tool?: string; // since 0.24: the tool of the call
  executor_key_sha256?: string; // since 0.24: the key that signs the call's receipt
  binds?: ApprovalBind[]; // since 0.24: the mandate's approval_binds
  cert_since?: string; // since 0.30: the certificate of an agent that the call names is as it is now since this time (certified_agent), and the person must have seen that
  signed_after?: string; // since 0.28: the last call for the same thing (no known result, or once_by) was at this time, and the person must have seen that
  require_args?: boolean; // since 0.15: the action has argument rules, so the approval must name args_sha256
}

/** Since 0.24, the mandate's approval_binds: what an approval must name besides the action, the amount and the agent. */
export type ApprovalBind = "tool" | "executor";
export const APPROVAL_BINDS: readonly string[] = ["tool", "executor"];

/** A tool name an approval can bind. A name longer than a receipt keeps whole could not be told from its short form. */
const toolOk = (t: unknown): t is string => typeof t === "string" && t.length > 0 && t.length <= MAX_NAME && !isBounded(t);

export const DEFAULT_TTL = "15m";
export const MAX_TTL_MS = 24 * 3600 * 1000;
export const CLOCK_SKEW_MS = 60 * 1000; // approved_at may be this much after the action (clocks differ)
const CURRENCY_RE = /^[A-Z]{3}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const NONCE_RE = /^[0-9a-f]{32}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const AGENT_RE = /^(?=.{1,324}$)agent:([a-z0-9-]+(?:\.[a-z0-9-]+)+)\/([a-z0-9][a-z0-9._-]{0,63})$/;
const KEYS = ["type", "v", "agent", "action", "amount", "currency", "args_sha256", "on_behalf_of", "tool", "executor_key_sha256", "reason", "approver", "approved_at", "expires_at", "nonce", "key_sha256", "sig"];

/** Since 0.31: one line of plain text. No control, invisible or direction characters (clean in show.ts): what a reader sees is what was signed. Never by "is this character assigned": that differs between versions of Node. */
export const MAX_REASON = 500;
const REASON_RULE = `reason must be one line of 1 to ${MAX_REASON} characters, with no control or invisible characters and no space at its ends`;
const reasonOk = (t: unknown): t is string => typeof t === "string" && t.length > 0 && t.length <= MAX_REASON && t === t.trim() && clean(t) === t;

/** "15m" → milliseconds. Throws outside 1 s to 24 h. */
export function parseTtl(ttl: string): number {
  const m = /^(\d{1,6})(s|m|h)$/.exec(ttl.trim());
  if (!m) throw new Error(`--ttl must look like 30s, 15m or 2h, not "${ttl}"`);
  const ms = Number(m[1]) * { s: 1000, m: 60_000, h: 3_600_000 }[m[2] as "s" | "m" | "h"];
  if (ms < 1000 || ms > MAX_TTL_MS) throw new Error("--ttl must be between 1s and 24h");
  return ms;
}

/** The approvers list of a mandate. undefined when the field is absent; throws when it is malformed. */
export function parseApprovers(v: unknown, where = "mandate"): Approver[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new Error(`${where}: approvers must be a list of { id, key }`);
  return v.map((x, i) => {
    const p = approverProblem(x);
    if (p) throw new Error(`${where}: approvers[${i}]: ${p}`);
    return { id: (x as Approver).id, key: (x as Approver).key };
  });
}

function approverProblem(x: unknown): string | undefined {
  if (!x || typeof x !== "object" || Array.isArray(x)) return "must be an object { id, key }";
  const a = x as Record<string, unknown>;
  for (const k of Object.keys(a)) if (k !== "id" && k !== "key") return `unknown field ${k}`;
  if (typeof a.id !== "string" || !/^person:.+/.test(a.id)) return "id must be person:<email>";
  if (typeof a.key !== "string") return "key must be an Ed25519 public key (SPKI PEM)";
  try {
    if (/PRIVATE KEY/.test(a.key)) return "this is a private key: the mandate must have the public one, and this key is not secret any more";
    if (createPublicKey(a.key).asymmetricKeyType !== "ed25519" || publicKeyAlg(a.key) !== "ed25519") return "key must be Ed25519, not of small order";
  } catch {
    return "key is not a valid public key PEM";
  }
  return undefined;
}

/** Shape problems of a mandate summary's approvers (for certificate checks). Never throws. */
export function approversShapeProblems(v: unknown): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v)) return ["mandate.summary.approvers must be a list"];
  return v.flatMap((x, i) => {
    const p = approverProblem(x);
    return p ? [`mandate.summary.approvers[${i}]: ${p}`] : [];
  });
}

/** Sign an approval with the person's key. Checks the input; does not check that the key is listed anywhere. */
export function makeApproval(priv: SigningKey, i: ApprovalInput, now = new Date()): Approval {
  if (!i.agent?.startsWith("agent:")) throw new Error("--agent must be agent:<id>");
  if (!i.action) throw new Error("--action is required");
  if (!/^person:.+/.test(i.by ?? "")) throw new Error("--by must be person:<email>");
  if (i.amount !== undefined && !AMOUNT_RE.test(i.amount)) throw new Error("--amount must be a decimal like 480.00");
  if (i.currency !== undefined && !CURRENCY_RE.test(i.currency)) throw new Error("--currency must be an ISO 4217 code like USD");
  if ((i.amount === undefined) !== (i.currency === undefined)) throw new Error("--amount and --currency go together");
  if (i.argsSha256 !== undefined && !HEX64.test(i.argsSha256)) throw new Error("--args-sha256 must be a sha256 hex digest");
  if (i.onBehalfOf !== undefined && (!AGENT_RE.test(i.onBehalfOf) || i.onBehalfOf === i.agent)) throw new Error("--for must be another agent's id agent:<domain>/<name>");
  if (i.tool !== undefined && !toolOk(i.tool)) throw new Error(`--tool must be a tool name of 1 to ${MAX_NAME} characters`);
  if (i.executorKeySha256 !== undefined && !HEX64.test(i.executorKeySha256)) throw new Error("--executor-key must be a public key (PEM), a certificate, or the key's sha256");
  if (i.reason !== undefined && !reasonOk(i.reason)) throw new Error(`--${REASON_RULE}`);
  for (const [bind, value, flag] of [["tool", i.tool, "--tool"], ["executor", i.executorKeySha256, "--executor-key"]] as const) if (value === undefined && i.binds?.includes(bind)) throw new Error(`${flag} is required: the mandate's approval_binds has ${JSON.stringify(bind)}`);
  const ttl = parseTtl(i.ttl ?? DEFAULT_TTL);
  const body: Omit<Approval, "sig"> = {
    type: "stet-approval",
    v: 1,
    agent: i.agent,
    action: i.action,
    amount: i.amount,
    currency: i.currency,
    args_sha256: i.argsSha256,
    on_behalf_of: i.onBehalfOf,
    tool: i.tool,
    executor_key_sha256: i.executorKeySha256,
    reason: i.reason,
    approver: i.by,
    approved_at: now.toISOString(),
    expires_at: new Date(now.getTime() + ttl).toISOString(),
    nonce: randomBytes(16).toString("hex"),
    key_sha256: keyFingerprint(publicPemOf(priv)),
  };
  const clean = JSON.parse(JSON.stringify(body)) as Omit<Approval, "sig">; // no undefined fields on disk
  return { ...clean, sig: signWith(priv, clean) };
}

/** Problems with the approval's own fields. Never throws. */
export function approvalShapeProblems(a: unknown): string[] {
  if (!a || typeof a !== "object" || Array.isArray(a)) return ["not a JSON object"];
  const x = a as Record<string, unknown>;
  const p: string[] = [];
  for (const k of Object.keys(x)) if (!KEYS.includes(k)) p.push(`unknown field ${k}`);
  if (x.type !== "stet-approval" || x.v !== 1) p.push("not a stet-approval v1");
  for (const k of ["agent", "action", "approver", "approved_at", "expires_at", "nonce", "key_sha256", "sig"]) if (typeof x[k] !== "string") p.push(`missing ${k}`);
  if (typeof x.approver === "string" && !/^person:.+/.test(x.approver)) p.push("approver must be person:<email>");
  if (typeof x.nonce === "string" && !NONCE_RE.test(x.nonce)) p.push("nonce must be 32 hex characters");
  if (typeof x.key_sha256 === "string" && !HEX64.test(x.key_sha256)) p.push("key_sha256 must be a sha256 hex digest");
  if (x.amount !== undefined && (typeof x.amount !== "string" || !AMOUNT_RE.test(x.amount))) p.push("amount must be a decimal string");
  if (x.currency !== undefined && (typeof x.currency !== "string" || !CURRENCY_RE.test(x.currency))) p.push("currency must be an ISO 4217 code");
  if ((x.amount === undefined) !== (x.currency === undefined)) p.push("amount and currency go together");
  if (x.args_sha256 !== undefined && (typeof x.args_sha256 !== "string" || !HEX64.test(x.args_sha256))) p.push("args_sha256 must be a sha256 hex digest");
  if (x.on_behalf_of !== undefined && (typeof x.on_behalf_of !== "string" || !AGENT_RE.test(x.on_behalf_of))) p.push("on_behalf_of must be agent:<domain>/<name>");
  if (x.tool !== undefined && !toolOk(x.tool)) p.push("tool must be a tool name of 1 to 256 characters");
  if (x.executor_key_sha256 !== undefined && (typeof x.executor_key_sha256 !== "string" || !HEX64.test(x.executor_key_sha256))) p.push("executor_key_sha256 must be a sha256 hex digest");
  if (x.reason !== undefined && !reasonOk(x.reason)) p.push(REASON_RULE);
  for (const k of ["approved_at", "expires_at"]) if (typeof x[k] === "string" && (!ISO_RE.test(x[k] as string) || Number.isNaN(Date.parse(x[k] as string)))) p.push(`${k} must be an ISO time in UTC`);
  if (!p.length) {
    const life = Date.parse(x.expires_at as string) - Date.parse(x.approved_at as string);
    if (life <= 0) p.push("expires_at must be after approved_at");
    else if (life > MAX_TTL_MS) p.push("an approval may live at most 24 h");
  }
  return p;
}

/** Since 0.31: why an approval does not count, as a code for a receipt (approvals_rejected), and as a text for a person. */
export type ApprovalIssueCode = (typeof APPROVAL_ISSUE_CODES)[number];
export const APPROVAL_ISSUE_CODES = ["bad_form", "other_agent", "other_action", "other_amount", "other_arguments", "no_arguments", "other_requester", "other_tool", "no_tool", "other_executor", "no_executor", "before_last_call", "before_certificate", "no_time", "expired", "not_yet", "not_an_approver", "other_key", "bad_signature", "used", "no_approvers_list"] as const;
export interface ApprovalIssue {
  code: ApprovalIssueCode;
  text: string;
}

/** The texts of approvalIssues. Empty means approved. */
export const approvalProblems = (a: unknown, exp: ApprovalExpect, approvers: Approver[] | undefined): string[] => approvalIssues(a, exp, approvers).map((x) => x.text);

/**
 * All reasons why `a` does not approve the action `exp`. Empty means approved.
 * `approvers` undefined: the signer cannot be checked (no list), only the fields and times are.
 */
export function approvalIssues(a: unknown, exp: ApprovalExpect, approvers: Approver[] | undefined): ApprovalIssue[] {
  const shape = approvalShapeProblems(a);
  if (shape.length) return shape.map((text) => ({ code: "bad_form", text }));
  const p: ApprovalIssue[] = [];
  const x = a as Approval;
  if (x.agent !== exp.agent) p.push({ code: "other_agent", text: `agent: the approval is for ${x.agent}, the call is by ${exp.agent}` });
  if (x.action !== exp.action) p.push({ code: "other_action", text: `action: the approval is for ${x.action}, the call is ${exp.action}` });
  // Exact strings: "150.00" and "150" are different approvals. The approver signs what the hook will record.
  const money = (amount?: string, currency?: string) => (amount === undefined && currency === undefined ? "no amount" : `${amount ?? "?"} ${currency ?? "?"}`);
  if (x.amount !== exp.amount || x.currency !== exp.currency) p.push({ code: "other_amount", text: `amount: the approval is for ${money(x.amount, x.currency)}, the call is ${money(exp.amount, exp.currency)}` });
  if (x.args_sha256 !== undefined && x.args_sha256 !== exp.args_sha256) p.push({ code: "other_arguments", text: "args_sha256: the approval is for other arguments" });
  // Argument rules (0.15): a person approves values, so the approval must name exactly these arguments.
  if (exp.require_args && x.args_sha256 === undefined) p.push({ code: "no_arguments", text: "args_sha256: the action has argument rules (arg_rules) or a rule for the first payment (first_time_by), so the approval must name the arguments (--args-file or --args-sha256)" });
  // Since 0.15: the person sees for whom the call runs. An approval without on_behalf_of covers only a call with no requester.
  if (x.on_behalf_of !== exp.on_behalf_of) p.push({ code: "other_requester", text: `on_behalf_of: the approval is for ${x.on_behalf_of ? `a call for ${x.on_behalf_of}` : "a call with no requester"}, the call is ${exp.on_behalf_of ? `for ${exp.on_behalf_of}` : "for no requester"}` });
  // Since 0.24: a tool or an executor in the approval always holds. approval_binds in the mandate makes them needed.
  if (x.tool !== undefined && x.tool !== exp.tool) p.push({ code: "other_tool", text: `tool: the approval is for ${JSON.stringify(x.tool)}, the call is ${exp.tool === undefined ? "of no named tool" : JSON.stringify(exp.tool.slice(0, MAX_NAME))}` });
  else if (x.tool === undefined && exp.binds?.includes("tool")) p.push({ code: "no_tool", text: "tool: the approval names no tool, and the mandate's approval_binds needs it (stet act approve --tool, stet 0.24 or newer)" });
  if (x.executor_key_sha256 !== undefined && x.executor_key_sha256 !== exp.executor_key_sha256) p.push({ code: "other_executor", text: "executor_key_sha256: the approval is for another gateway or agent folder (another key signs this call)" });
  else if (x.executor_key_sha256 === undefined && exp.binds?.includes("executor")) p.push({ code: "no_executor", text: "executor_key_sha256: the approval names no executor, and the mandate's approval_binds needs it (stet act approve --executor-key, stet 0.24 or newer)" });
  // Whole seconds: an approval of the same second counts.
  if (exp.signed_after !== undefined && !(Math.floor(Date.parse(x.approved_at) / 1000) >= Math.floor(Date.parse(exp.signed_after) / 1000))) p.push({ code: "before_last_call", text: `the approval (${x.approved_at}) is from before the last call for the same thing (${exp.signed_after}): a person must look first what that one did, then approve again` });
  if (exp.cert_since !== undefined && !(Math.floor(Date.parse(x.approved_at) / 1000) >= Math.floor(Date.parse(exp.cert_since) / 1000))) p.push({ code: "before_certificate", text: `the approval (${x.approved_at}) is from before the certificate of the other agent was as it is now (seen ${exp.cert_since}): show the person the new reason, then approve again` });
  const at = Date.parse(exp.at);
  if (Number.isNaN(at)) p.push({ code: "no_time", text: "the call has no valid time" });
  else {
    if (at > Date.parse(x.expires_at)) p.push({ code: "expired", text: `expired: the approval was valid until ${x.expires_at}, the call is at ${exp.at}` });
    if (at + CLOCK_SKEW_MS < Date.parse(x.approved_at)) p.push({ code: "not_yet", text: `the approval (${x.approved_at}) is later than the call (${exp.at})` });
  }
  if (approvers) {
    const listed = approvers.filter((y) => y.id.toLowerCase() === x.approver.toLowerCase());
    if (!listed.length) p.push({ code: "not_an_approver", text: `${x.approver} is not in the mandate's approvers` });
    else {
      const key = listed.find((y) => {
        try {
          return keyFingerprint(y.key) === x.key_sha256;
        } catch {
          return false;
        }
      });
      if (!key) p.push({ code: "other_key", text: `the approval is signed with a key that is not listed for ${x.approver}` });
      else {
        const { sig, ...body } = x;
        if (!verifyWith(key.key, body, sig)) p.push({ code: "bad_signature", text: "bad signature" });
      }
    }
  }
  return p;
}
