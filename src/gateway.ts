// stet gateway (GATEWAY.md): an MCP proxy that runs the mandate check outside the agent. It forwards every
// message unchanged except tools/call: kill switch, tool -> action, decide, signed approval for ask, then the
// upstream call and a signed `act` receipt (checked_by: gateway). The agent cannot skip a check it does not run.
// SECURITY CODE: the checks here decide whether a tool call reaches the real server.
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { join, resolve } from "node:path";
import { randomUUID, timingSafeEqual, type KeyObject } from "node:crypto";
import type { Readable } from "node:stream";
import type { ChildProcess } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { mandateSigProblem } from "./mandatesig";
import { AmbiguousJson, parseSigned } from "./strict-json";
import { parseToolMap, type ToolMapEntry } from "./mandate";
import { askAgain, asksOverAmount, sumKeys, ApprovalNotCounted, RequestNotKept, ReservationKept, approvalNonces, checkApprovalIssues, CLAIMED_PERSON, countsToday, MAX_REJECTED, DaySums, decide, loadMandateBytes, mayAsk, recordAction, reserveNonce, reserveSpend, todaySpend, withNote, type Decision, type MandateDoc, type Outcome, type StopReason } from "./act";
import { AGENT_ID_RE } from "./agentcert";
import { approvalShapeProblems, type Approval } from "./approval";
import { clean, failure, message, ours, relay, say, shellArg, warn } from "./show";
import { pinWarning, policyProblem } from "./anchor";
import { stetDir } from "./config";
import { unwrapCertificate } from "./disclose";
import { canonical, keyFingerprint, publicPemOf, sha } from "./keys";
import { certStatus, STATUS_TOTAL_MS, shownText, stopped, stopState, type CertStatus, type CertStatusOptions, type StatusAsOf } from "./killswitch";
import { ensureKeys, logProblem, type RejectedApproval } from "./receipts";
import { checkOnBehalf, reserveRequest, type OnBehalfCode, type OnBehalfResult, releaseRequest } from "./onbehalfcheck";
import { checkPeers } from "./peercheck";
import { payeesFor } from "./payeelist";
import { firstTimeRule, rateRules } from "./historyrules";
import { makeDir, readKey, writeInside } from "./safefs";
import { today } from "./spec";
import { AMOUNT_RE, CURRENCY_RE } from "./bounds";
import { releaseReservation } from "./spend";

const MAX_APPROVAL_FILES = 10_000;
const MAX_APPROVAL_BYTES = 64 * 1024;
const PREVIEW_CHARS = 4000;
const CALL_TIMEOUT_MS = 23 * 3600 * 1000;
/**
 * Name parts that look like money (GATEWAY.md, Money-name rule): anywhere in the name. "total" counts only as the
 * last part (order_total, but not total_pages). Not value or sum: too common outside money.
 */
export const MONEY_PARTS = new Set(["amount", "amt", "currency", "price", "cost", "fee", "cents", "cent"]);
const MONEY_LAST_PARTS = new Set(["total"]);
const MONEY_MAX_DEPTH = 8;
const MONEY_MAX_NODES = 10_000;
// Cyrillic and Greek letters that look like Latin ones, folded before the split (review N-2).
const CONFUSABLE: Record<string, string> = {
  а: "a", в: "b", е: "e", к: "k", м: "m", н: "h", о: "o", р: "p", с: "c", т: "t", у: "y", х: "x", і: "i", ј: "j", ѕ: "s", ԁ: "d", ԛ: "q", ԝ: "w", ү: "y", һ: "h", ӏ: "l",
  А: "A", В: "B", Е: "E", К: "K", М: "M", Н: "H", О: "O", Р: "P", С: "C", Т: "T", У: "Y", Х: "X", І: "I", Ј: "J", Ѕ: "S",
  α: "a", ο: "o", ρ: "p", τ: "t", υ: "u", ν: "v", ι: "i", κ: "k", ε: "e", ϲ: "c", χ: "x", μ: "u",
  Α: "A", Β: "B", Ε: "E", Ζ: "Z", Η: "H", Ι: "I", Κ: "K", Μ: "M", Ν: "N", Ο: "O", Ρ: "P", Τ: "T", Υ: "Y", Χ: "X",
};

/** The lowercase parts of an argument name: NFKC, marks and invisible characters removed, lookalikes folded, split on _ - digits and camelCase. */
export function nameParts(name: string): string[] {
  const folded = [...name.normalize("NFKD").replace(/[\p{M}\p{Cf}]/gu, "").normalize("NFKC")].map((c) => CONFUSABLE[c] ?? c).join("");
  return folded
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/([A-Z])(?=[A-Z][a-z])/g, "$1 ") // linear: a name of megabytes must not stop the gateway
    .split(/[^A-Za-z]+/)
    .filter(Boolean)
    .map((p) => p.toLowerCase());
}

const singular = (p: string) => (p.endsWith("s") ? p.slice(0, -1) : p);
const isMoneyName = (name: string) => {
  const parts = nameParts(name);
  const last = parts.at(-1);
  return parts.some((p) => MONEY_PARTS.has(p) || MONEY_PARTS.has(singular(p))) || (last !== undefined && (MONEY_LAST_PARTS.has(last) || MONEY_LAST_PARTS.has(singular(last))));
};

/**
 * The path of the first argument, at any depth, whose name looks like money; "" when the arguments are too deep or
 * too large to check (fail safe); undefined when none.
 */
export function moneyArg(args: Record<string, unknown>): string | undefined {
  let nodes = 0;
  const walk = (v: unknown, path: string, depth: number): string | undefined => {
    if (++nodes > MONEY_MAX_NODES || depth > MONEY_MAX_DEPTH) return "";
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) {
        const r = walk(v[i], `${path}[${i}]`, depth + 1);
        if (r !== undefined) return r;
      }
    } else if (v && typeof v === "object") {
      for (const [k, x] of Object.entries(v)) {
        const p = path ? `${path}.${k}` : k;
        if (isMoneyName(k)) return p;
        const r = walk(x, p, depth + 1);
        if (r !== undefined) return r;
      }
    }
    return undefined;
  };
  return walk(args, "", 0);
}

/** Reason codes of a blocked call (GATEWAY.md). */
export type GatewayReason = "stopped" | "cert_invalid" | "mandate_changed" | "bad_arguments" | "mapped_action" | "mandate_deny" | "approval_required" | "upstream_closed" | "internal_error" | OnBehalfCode;

/** The tools/call params._meta keys a client sets for a call made on behalf of another agent (since 0.15). */
export const META_ON_BEHALF_OF = "stet/on_behalf_of";
export const META_ON_BEHALF_REQUEST = "stet/on_behalf_request";

// The tool_map parser lives in mandate.ts since 0.24 (the strict mandate parser checks it for every reader).
export { parseToolMap, type ToolMapEntry };

export type Mapped = { ok: true; action: string; amount?: string; currency?: string } | { ok: false; reason: GatewayReason; why: string; action: string };

/**
 * The arguments as the mandate's arg_rules name them (since 0.15), and the names that may pass without a rule.
 * Own properties only. With arg_names, the rule name reads the named tool argument (that tool argument is consumed),
 * and a call that also passes the rule name itself is refused: the tool could read either one (review F-4).
 * allowed: only the amount and currency arguments (validated as a decimal and an ISO 4217 code). tool_map allowed_args
 * never exempts an argument from the rules: free arguments are { "any": true } in the mandate (review N-1).
 */
export function ruleArgs(e: ToolMapEntry | undefined, args: Record<string, unknown>): { args: Record<string, unknown>; allowed: Set<string> } | { why: string } {
  const names = e?.arg_names ?? {};
  const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
  const targets = new Set(Object.values(names));
  for (const k of Object.keys(args)) if (own(names, k) && names[k] !== k) return { why: `argument ${JSON.stringify(k)} is a rule name that tool_map maps to ${JSON.stringify(names[k])}: pass only ${JSON.stringify(names[k])}` };
  const out: Record<string, unknown> = Object.create(null); // no prototype: an argument named __proto__ stays an argument
  for (const [k, v] of Object.entries(args)) if (!targets.has(k) || own(names, k)) out[k] = v;
  for (const [rule, toolArg] of Object.entries(names)) if (own(args, toolArg)) out[rule] = args[toolArg];
  return { args: out, allowed: new Set(e?.amount_arg ? [e.amount_arg, e.currency_arg!] : []) };
}

/**
 * Tool name -> action (GATEWAY.md, Mapping). A tool in tool_map: its action; amount and currency only from the named
 * arguments. Any other tool: the action is the tool name, with no amount. A tool that is not in tool_map but has the
 * name of an action that tool_map maps to is denied, so an unmapped twin cannot skip the amount check.
 */
export function mapTool(toolMap: Map<string, ToolMapEntry> | undefined, tool: string, args: Record<string, unknown>): Mapped {
  const e = toolMap?.get(tool);
  if (!e) {
    if (toolMap && [...toolMap.values()].some((x) => x.action === tool)) return { ok: false, reason: "mapped_action", action: tool, why: `the action ${tool} is reached only through the tools in the mandate's tool_map` };
    return { ok: true, action: tool };
  }
  if (e.strict_args) {
    const allowed = new Set([...(e.allowed_args ?? []), ...(e.amount_arg ? [e.amount_arg, e.currency_arg!] : []), ...Object.values(e.arg_names ?? {})]);
    const extra = Object.keys(args).filter((k) => !allowed.has(k));
    if (extra.length) return { ok: false, reason: "bad_arguments", action: e.action, why: `argument${extra.length === 1 ? "" : "s"} ${extra.map((k) => JSON.stringify(k)).join(", ")} not in allowed_args (strict_args)` };
  }
  if (!e.amount_arg) return { ok: true, action: e.action };
  const read = (k: string, what: "amount" | "currency"): { v?: string; why?: string } => {
    if (!Object.prototype.hasOwnProperty.call(args, k)) return { why: `the tool_map names the argument "${k}" for the ${what}, the call has none` };
    const v = args[k];
    if (what === "amount" && typeof v === "number") {
      const s = Number.isFinite(v) && v >= 0 ? String(v) : "";
      return AMOUNT_RE.test(s) ? { v: s } : { why: `${what} argument "${k}" is not a decimal like 480.00` };
    }
    if (typeof v !== "string") return { why: `${what} argument "${k}" must be a string${what === "amount" ? " or a number" : ""}` };
    if (!(what === "amount" ? AMOUNT_RE : CURRENCY_RE).test(v)) return { why: what === "amount" ? `amount argument "${k}" is not a decimal like 480.00` : `currency argument "${k}" is not an ISO 4217 code like USD` };
    return { v };
  };
  const a = read(e.amount_arg, "amount");
  if (a.why) return { ok: false, reason: "bad_arguments", action: e.action, why: a.why };
  const c = read(e.currency_arg!, "currency");
  if (c.why) return { ok: false, reason: "bad_arguments", action: e.action, why: c.why };
  return { ok: true, action: e.action, amount: a.v, currency: c.v };
}

/** sha256 of the canonical JSON of the tool arguments (RECEIPTS.md, Signature). The approval binds this hash. */
export const argsHash = (args: Record<string, unknown>) => sha(canonical(args));

/**
 * Since 0.24: the args_sha256 of a blocked receipt whose arguments could not be hashed (nested too deep). It is the
 * sha256 of this fixed text, so a reader can tell it from the hash of real arguments (GATEWAY.md, Receipts).
 */
export const ARGS_UNHASHABLE = sha("stet-gateway:arguments-not-hashable");

/** A readers-writer lock: calls without an amount share it; calls with an amount (limits, approvals) run alone. */
class RwLock {
  private readers = 0;
  private writer = false;
  private queue: { write: boolean; go: () => void }[] = [];
  async run<T>(write: boolean, f: () => Promise<T>): Promise<T> {
    await new Promise<void>((go) => {
      this.queue.push({ write, go });
      this.pump();
    });
    try {
      return await f();
    } finally {
      if (write) this.writer = false;
      else this.readers--;
      this.pump();
    }
  }
  private pump() {
    while (this.queue.length) {
      const next = this.queue[0]!;
      if (this.writer || (next.write && this.readers > 0)) return;
      this.queue.shift();
      if (next.write) this.writer = true;
      else this.readers++;
      next.go();
      if (next.write) return;
    }
  }
}

export interface GatewayOptions {
  root: string;
  mandateFile: string;
  cert: string; // file, serial or agent id
  approvalsDir?: string; // default <root>/.stet/approvals/inbox
  key?: KeyObject; // the gateway key; without it the folder key signs (and the certificate must name it as receipt_key)
  observe?: boolean;
  hideUnmapped?: boolean;
  agent?: string; // default: the certificate's agent id
  status?: Omit<CertStatusOptions, "gatewayKey">;
  log?: (line: string) => void;
  cancelGraceMs?: number; // a cancelled call waits this long for the upstream's answer (default 30 s)
  peerCerts?: string[]; // since 0.15: requesters' certificate files; other requesters are looked up in the registry by agent id
}

/** Answers the gateway makes up when the call was sent but no upstream answer came: outcome unknown. */
const UNKNOWN = new WeakSet<object>();
function unknownAnswer(id: string | number, code: number, message: string): Response {
  const r: Response = { jsonrpc: "2.0", id, error: { code, message } };
  UNKNOWN.add(r);
  return r;
}

/** No answer comes any more: the upstream ended, or the client closed its side. `ran`: a checked call that was sent. */
function lostAnswer(id: string | number, why: string, ran: boolean): Response {
  const r = unknownAnswer(id, -32603, `stet gateway: ${why}${ran ? ": the call may have run (outcome unknown)" : ""}`);
  r.error!.data = { stet_gateway: { reason: "upstream_closed", why, ...(ran ? { outcome: "unknown" } : {}) } };
  return r;
}

/** A tool result or a JSON-RPC error from upstream, as one response message. */
type Response = { jsonrpc: "2.0"; id: string | number; result?: Record<string, unknown>; error?: { code: number; message: string; data?: unknown } };

export class Gateway {
  readonly root: string;
  readonly mandate: MandateDoc;
  readonly mandateSha: string;
  readonly toolMap?: Map<string, ToolMapEntry>;
  readonly approvalsDir: string;
  private readonly mandateWarning?: string;
  agent = "";
  private gatewayPub?: string;
  private peerHints = new Set<string>(); // what the lookups of a certified_agent rule said to the operator
  private peerCerts = new Map<string, string>(); // requester agent id -> certificate file
  private lock = new RwLock();
  private sums = new DaySums(); // what ran today, also when a receipt is lost
  private unwritten = false; // the last receipt could not be written
  log: (line: string) => void; // also used by ProxySession

  private constructor(readonly o: GatewayOptions) {
    this.root = resolve(o.root);
    // One read: the doc, the tool map, the hash and the signature check all use the same bytes (review M-003).
    // Since 0.24: the strict parser (mandate.ts) read it: no key twice, no unknown field, every field type-checked.
    const { doc, bytes, toolMap, warning } = loadMandateBytes(o.mandateFile);
    this.mandateWarning = warning;
    this.mandate = doc;
    // Since 0.20: refuse to start on a mandate with a broken signature, or an unsigned one when signatures are required.
    const sigProblem = mandateSigProblem(this.root, o.mandateFile, bytes);
    if (sigProblem) throw failure(say`${ours(sigProblem.why)}: ${message(sigProblem.detail, sigProblem)}`);
    this.mandateSha = sha(bytes);
    this.toolMap = toolMap;
    // An allowed_args entry without a rule, for an action with arg_rules, would be denied on every call: say so at
    // start instead (review N-1). Free arguments are { "any": true } in arg_rules.
    for (const [tool, e] of this.toolMap ?? []) {
      const rules = this.mandate.arg_rules?.get(e.action);
      if (!rules) continue;
      const names = e.arg_names ?? {};
      for (const a of e.allowed_args ?? []) {
        const viaTarget = Object.entries(names).some(([rule, target]) => target === a && rules.has(rule));
        if (!rules.has(a) && !viaTarget && a !== e.amount_arg && a !== e.currency_arg) throw new Error(`${o.mandateFile}: tool_map.${tool}.allowed_args lists ${JSON.stringify(a)}, but arg_rules.${e.action} has no rule for it: add { "any": true } for a free argument`);
      }
    }
    this.approvalsDir = resolve(o.approvalsDir ?? join(stetDir(this.root), "approvals", "inbox"));
    const write = o.log ?? ((l: string) => warn(say`stet gateway: ${l}`));
    this.log = (l) => void write(clean(l)); // one event is one line, whatever text a client or a file puts in it
    if (o.key) this.gatewayPub = this.sums.signer = publicPemOf(o.key);
    for (const f of o.peerCerts ?? []) {
      let id: unknown;
      try {
        // The same wrapper rule as stet agent verify (since 0.24): a presentation or a registry entry, nothing else.
        id = (unwrapCertificate(JSON.parse(readFileSync(resolve(f), "utf8"))) as { agent?: { id?: unknown } } | null)?.agent?.id;
      } catch (e) {
        throw new Error(`--peer-certs: cannot read ${f}: ${(e as Error).message}`);
      }
      if (typeof id !== "string" || !AGENT_ID_RE.test(id)) throw new Error(`--peer-certs: ${f} names no agent id`);
      if (this.peerCerts.has(id)) throw new Error(`--peer-certs: two certificates for ${id}`);
      this.peerCerts.set(id, resolve(f));
    }
  }

  /** Load the mandate and check the certificate once. A bad status at start only logs: every call then denies. */
  static async open(o: GatewayOptions): Promise<Gateway> {
    const g = new Gateway(o);
    ensureKeys(g.root);
    if (o.approvalsDir) mkdirSync(g.approvalsDir, { recursive: true });
    else makeDir(g.root, g.approvalsDir);
    // `stet receipts verify` in this folder then accepts the gateway's lines too.
    if (g.gatewayPub) writeInside(g.root, join(stetDir(g.root), "keys", "gateway.pub.pem"), g.gatewayPub);
    const s = await g.status();
    const agent = o.agent ?? s.agent ?? (AGENT_ID_RE.test(o.cert) ? o.cert : undefined);
    if (!agent || !AGENT_ID_RE.test(agent)) throw new Error("cannot tell the agent id from the certificate: pass --agent agent:<domain>/<name>");
    g.agent = agent;
    g.settle(s, false);
    const wrong = policyProblem(g.root) ?? pinWarning(g.root);
    if (wrong) g.log(`warning: ${wrong}`);
    if (!s.ok) g.log(`warning: every call will be denied until this is fixed: ${s.why}`);
    else if (s.mandate_sha256 !== undefined && s.mandate_sha256 !== g.mandateSha) g.log(`warning: --mandate is not the certificate's mandate (sha256 ${g.mandateSha.slice(0, 12)}… vs ${s.mandate_sha256.slice(0, 12)}…): every call will be denied`);
    const noLog = logProblem(g.root);
    if (noLog) g.log(`warning: ${o.observe ? "calls will run without receipts" : "every call will be denied"} until a receipt can be written: ${noLog}`);
    if (asksOverAmount(g.mandate) && !g.mandate.approvers) g.log("warning: the mandate has human_approval_over (or approval_over, once_by or a history rule that asks) but no approvers: no signed approval can count, so every ask is blocked (add approvers, RECEIPTS.md, Signed approvals)");
    if (g.mandateWarning) g.log(`warning: ${g.mandateWarning}`);
    const shared = g.sharedActions();
    if (shared.length) g.log(`warning: an approval names the action, not the tool: ${shared.join("; ")}. One approval lets any of these tools run once with the same arguments. To bind it, add "approval_binds": ["tool"] to the mandate (RECEIPTS.md, Signed approvals)`);
    if (o.observe) g.log("observe mode: calls run whatever the mandate says (the kill switch still stops them); receipts keep the real decision");
    return g;
  }

  /** Actions that can need an approval and that more than one tool runs, when approvals are not bound to a tool. */
  private sharedActions(): string[] {
    if (this.mandate.approval_binds?.includes("tool")) return [];
    const tools = new Map<string, string[]>();
    for (const [tool, e] of this.toolMap ?? []) tools.set(e.action, [...(tools.get(e.action) ?? []), tool]);
    return [...tools].filter(([action, t]) => t.length > 1 && (asksOverAmount(this.mandate) || mayAsk(this.mandate, action, false))).map(([action, t]) => `${shownName(action)} (${t.slice(0, 5).map(shownName).join(", ")}${t.length > 5 ? ", …" : ""})`);
  }

  /**
   * Why the last certificate check was not good, as "(reason): why", or undefined. Set by every tools/call, at
   * start and by recheck(); while it is set, a session forwards only what a stopped gateway forwards (ProxySession).
   */
  certBlock?: string;
  private rechecking = false;
  private lastRecheck = 0;

  /** What blocks, in the order of call(): the status, a certificate for another agent, another or a changed mandate. */
  private blockOf(s: CertStatus): string | undefined {
    if (!s.ok) return `(cert_invalid): ${s.why}`;
    if (s.agent !== undefined && this.agent && s.agent !== this.agent) return `(cert_invalid): the certificate is for ${s.agent}, this gateway acts for ${this.agent}`;
    if (s.mandate_sha256 !== undefined && s.mandate_sha256 !== this.mandateSha) return "(mandate_changed): --mandate is not the certificate's mandate (sha256 differs)";
    let now = "";
    try {
      now = sha(readFileSync(resolve(this.o.mandateFile)));
    } catch {}
    return now !== this.mandateSha ? "(mandate_changed): the mandate file changed since the gateway started: restart the gateway" : undefined;
  }

  /**
   * Take a status as the gateway's state. One read that only failed (status_unchecked: the registry did not answer)
   * after a good one does not block the other methods at once: it is read once more, and that answer decides.
   * The tools/call that saw the failed read is denied either way.
   */
  private settle(s: CertStatus, retry = true): void {
    if (s.operator_hint) this.log(`for the operator: ${s.operator_hint}`);
    const transient = !s.ok && s.reasons.length === 1 && s.reasons[0] === "status_unchecked";
    if (retry && transient && this.certBlock === undefined) {
      void this.status().then((again) => this.settle(again, false));
      return;
    }
    this.certBlock = this.blockOf(s);
  }

  /** Read the certificate status again, in the background and at most every 5 s (the status cache makes it cheap). */
  recheck(): void {
    if (this.rechecking || Date.now() - this.lastRecheck < 5000) return;
    this.rechecking = true;
    this.lastRecheck = Date.now();
    void this.status()
      .then((s) => this.settle(s))
      .finally(() => void (this.rechecking = false));
  }

  private status() {
    return certStatus(this.root, this.o.cert, { ...this.o.status, ...(this.gatewayPub ? { gatewayKey: this.gatewayPub } : {}) });
  }

  /** The key that signs this gateway's receipts: a signed request must name it (review F-4). */
  executorKey(): string {
    return keyFingerprint(this.gatewayPub ?? readKey(join(stetDir(this.root), "keys", "public.pem")));
  }

  /** Does tools/list show this tool (--hide-unmapped)? Only tools whose action is in the mandate. */
  listed(tool: string): boolean {
    const m = mapTool(this.toolMap, tool, {});
    const action = this.toolMap?.get(tool)?.action ?? (m.ok ? m.action : undefined);
    return action !== undefined && this.mandate.actions.includes(action);
  }

  /**
   * One tools/call. `forward` sends it upstream and resolves with the upstream response. Returns the response for
   * the client: the upstream one, or a tool error that says why the call was blocked.
   */
  async call(id: string | number, params: unknown, forward: () => Promise<Response>): Promise<Response> {
    const p = (params && typeof params === "object" && !Array.isArray(params) ? params : {}) as { name?: unknown; arguments?: unknown; _meta?: unknown };
    if (typeof p.name !== "string" || !p.name) return { jsonrpc: "2.0", id, error: { code: -32602, message: "tools/call needs params.name" } };
    const tool = p.name;
    const rawArgs = p.arguments === undefined ? {} : p.arguments;
    const argsOk = !!rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs);
    const args = (argsOk ? rawArgs : {}) as Record<string, unknown>;
    // Hashing and mapping read the client's arguments: arguments nested too deep throw (RangeError). Since 0.24 that
    // is a blocked call with its receipt like every other failed check; the receipt then carries ARGS_UNHASHABLE.
    let args_sha256 = ARGS_UNHASHABLE;
    let mapped: Mapped;
    let early: unknown;
    try {
      args_sha256 = sha(canonical(rawArgs ?? null));
      mapped = argsOk ? mapTool(this.toolMap, tool, args) : ({ ok: false, reason: "bad_arguments", action: this.toolMap?.get(tool)?.action ?? tool, why: "params.arguments must be an object" } as Mapped);
    } catch (e) {
      early = e ?? new Error("unknown error");
      mapped = { ok: false, reason: "internal_error", action: this.toolMap?.get(tool)?.action ?? tool, why: "the arguments could not be read" };
    }
    // On behalf of another agent (since 0.15): the client names the requester in params._meta. A claim unless signed.
    const meta = p._meta && typeof p._meta === "object" && !Array.isArray(p._meta) ? (p._meta as Record<string, unknown>) : {};
    const forRaw = Object.prototype.hasOwnProperty.call(meta, META_ON_BEHALF_OF) ? meta[META_ON_BEHALF_OF] : undefined;
    const forReq = Object.prototype.hasOwnProperty.call(meta, META_ON_BEHALF_REQUEST) ? meta[META_ON_BEHALF_REQUEST] : undefined;
    const forAgent = typeof forRaw === "string" && AGENT_ID_RE.test(forRaw) && forRaw !== this.agent ? forRaw : undefined;
    const metaBad = (forRaw !== undefined && forAgent === undefined) || (forReq !== undefined && forRaw === undefined) ? `params._meta["${META_ON_BEHALF_OF}"] must be another agent's id agent:<domain>/<name>${forReq !== undefined && forRaw === undefined ? `, and is needed with "${META_ON_BEHALF_REQUEST}"` : ""}` : undefined;
    // Calls with an amount, or that may need an approval, run one at a time: the daily sum and the approval order need
    // it (GATEWAY.md, Limits). An approved call must have no receipt of another call between its start and its own.
    const alone = mapped.ok && (mapped.amount !== undefined || mayAsk(this.mandate, mapped.action, forAgent !== undefined));
    // Since 0.24: an exception before the call was sent upstream is a deny with its receipt (internal_error), never a
    // bare JSON-RPC error without a receipt. Once the call was sent, run() writes its receipt whatever happens.
    let sent = false;
    const forwardOnce = () => {
      sent = true;
      return forward();
    };
    // What the receipt of a failed check keeps: the requester, and the revocation list once the status was read.
    const known: { status?: StatusAsOf; reserved?: ReceiptBase } = {};
    return this.lock.run(alone, async () => {
      try {
        if (early !== undefined) throw early;
        return await this.checked(id, tool, rawArgs, args, args_sha256, mapped, { forAgent, forReq, metaBad }, forwardOnce, known);
      } catch (e) {
        if (sent) throw e;
        if (known.reserved?.reservation !== undefined) this.release(known.reserved);
        const why = clip(`the gateway's check failed (${(e as Error)?.message ?? String(e)}): denied`);
        this.receipt({ tool, action: mapped.action, args_sha256, started_at: new Date().toISOString(), ...(mapped.ok && mapped.amount !== undefined ? { amount: mapped.amount, currency: mapped.currency } : {}), ...(forAgent ? { on_behalf_of: forAgent, on_behalf_request: forReq } : {}), ...(known.status ? { status: known.status } : {}), outcome: "blocked", decision: "deny", why: stopReason("internal_error") });
        this.log(`DENY ${shownName(tool)} (${shownName(mapped.action)}): internal_error: ${why}`);
        return toolError(id, "internal_error", "deny", why, {});
      }
    });
  }

  /** The checks of one tools/call, in order (GATEWAY.md). Runs under the lock. */
  private async checked(id: string | number, tool: string, rawArgs: unknown, args: Record<string, unknown>, args_sha256: string, mapped: Mapped, ob: { forAgent?: string; forReq?: unknown; metaBad?: string }, forward: () => Promise<Response>, known: { status?: StatusAsOf; reserved?: ReceiptBase } = {}): Promise<Response> {
    const { forAgent, forReq, metaBad } = ob;
    {
      const started_at = new Date().toISOString();
      const base: Omit<ReceiptBase, "amount" | "currency"> = { tool, action: mapped.action, args_sha256, started_at, ...(forAgent ? { on_behalf_of: forAgent, on_behalf_request: forReq } : {}) };
      const block = (decision: Decision, reason: GatewayReason, text: string, extra: Record<string, unknown> = {}, rule?: string, rejected?: RejectedApproval[]) => {
        const why = decision === "deny" ? clip(text) : text; // an ask has a whole command, and only names of the mandate
        const money = mapped.ok && mapped.amount !== undefined ? { amount: mapped.amount, currency: mapped.currency } : {};
        this.receipt({ ...base, ...money, outcome: "blocked", decision, why: stopReason(reason, rule, rejected) });
        this.log(`${decision.toUpperCase()} ${shownName(tool)} (${shownName(mapped.action)}): ${reason}: ${why}`);
        return toolError(id, reason, decision, why, extra);
      };
      // A deny of the mandate: in observe mode the call runs, and its receipt says why it would have been stopped.
      const refuse = (r: ReceiptBase, reason: GatewayReason, text: string, rule?: string, extra: Record<string, unknown> = {}) => (this.o.observe ? this.run(id, { ...r, why: stopReason(reason, rule) }, "deny", forward) : block("deny", reason, text, extra, rule));
      // 1. Kill switch: also in observe mode.
      const stop = stopState(this.root);
      if (stop) return block("deny", "stopped", stop.why, { code: stop.code }, stop.code);
      const s = await this.status();
      this.settle(s);
      if (s.status_as_of) base.status = known.status = s.status_as_of; // since 0.21: every receipt after this point names the list
      if (!s.ok) return block("deny", "cert_invalid", s.why, { cert: { reasons: s.reasons, serial: s.serial } }, s.reasons[0]);
      if (s.agent !== undefined && s.agent !== this.agent) return block("deny", "cert_invalid", `the certificate is for ${s.agent}, this gateway acts for ${this.agent}`);
      if (s.mandate_sha256 !== undefined && s.mandate_sha256 !== this.mandateSha) return block("deny", "mandate_changed", "--mandate is not the certificate's mandate (sha256 differs)");
      let now: string;
      try {
        now = sha(readFileSync(resolve(this.o.mandateFile)));
      } catch {
        now = "";
      }
      if (now !== this.mandateSha) return block("deny", "mandate_changed", "the mandate file changed since the gateway started: restart the gateway");
      // No call without a receipt (since 0.24 every call, not only one with a limit). Observe mode never blocks: the log says it.
      const noLog = this.unwritten ? "the last receipt could not be written" : this.logBlocked();
      if (noLog && !this.o.observe) return block("deny", "mandate_deny", `${noLog}, so no call runs until one can be written again. This denial tries it: repair the folder (the gateway's log names the error), then call again`, {}, "log_not_writable");
      // 2. Mapping and arguments. In observe mode a deny is recorded, not enforced.
      if (metaBad) return refuse(base, "on_behalf_denied", metaBad);
      if (!mapped.ok) return refuse(base, mapped.reason, mapped.why);
      // Money-name rule (a safety net; strict_args is the real control): a tool that is NOT in tool_map, under a
      // mandate with approval or limits, whose arguments carry a money-like name at any depth: the amount would
      // never be checked, so deny (review F-4, N-2). Tools in tool_map are the mandate author's decision.
      if (!this.toolMap?.has(tool) && (this.mandate.human_approval_over !== undefined || this.mandate.limits?.length)) {
        const money = moneyArg(args);
        if (money !== undefined) {
          const why = money === "" ? `the arguments of ${tool} are too deep or too large to check for money names` : `argument ${JSON.stringify(money)} looks like money, but ${tool} is not in the mandate's tool_map: map it with amount_arg and currency_arg`;
          return refuse(base, "bad_arguments", why, "unmapped_money");
        }
      }
      // 3. Decide, with the same code as stet act check.
      const input = { action: mapped.action, amount: mapped.amount, currency: mapped.currency };
            let callArgs: Record<string, unknown> | undefined;
      let allowedArgs: string[] | undefined;
      if (this.mandate.arg_rules?.has(input.action) || firstTimeRule(this.mandate.history, input.action) || this.mandate.limits?.some((l) => l.action === input.action && (l.approval_sum_by || l.once_by))) {
        const ra = ruleArgs(this.toolMap?.get(tool), args);
        if ("why" in ra) return refuse({ ...base, amount: input.amount, currency: input.currency }, "bad_arguments", ra.why);
        callArgs = ra.args;
        allowedArgs = [...ra.allowed];
      }
      // One time limit for this lookup and the ones for a requester below.
      const status: CertStatusOptions = { ...this.o.status, until: performance.now() + STATUS_TOTAL_MS };
      // Before the sums are read: a lookup takes time, and nothing may come between a sum and its decision.
      const peers = await checkPeers(this.root, this.mandate, { action: input.action, args: callArgs }, status, (h) => {
        if (this.peerHints.size < 100 && !this.peerHints.has(h)) this.log(`for the operator: ${h}`); // each once, not at every call
        this.peerHints.add(h);
      });
      const payees = payeesFor(this.root, this.mandate.arg_rules?.get(input.action));
      let sum_keys = sumKeys(this.root, [this.mandate], { ...input, args: callArgs });
      const { spent, sums, once, known: knownBefore, calls, cut, note } = todaySpend(this.root, this.mandate, { ...input, sum_keys, args_sha256 }, undefined, this.sums);
      const d = askAgain(this.root, withNote(decide(this.mandate, { ...input, args: callArgs, allowedArgs, sums, once, known: knownBefore, calls, peers, payees }, today(), spent, forAgent !== undefined), note), { ...input, args_sha256 });
      const full: ReceiptBase = { ...base, sum_keys, amount: input.amount, currency: input.currency, args_checked: d.args_checked, args_rules_sha256: d.args_rules_sha256, payee_lists: d.payee_lists };
      // A check that failed inside decide is never "observed": the call is blocked (internal_error).
      if (d.code === "internal_error") return block("deny", "internal_error", d.why);
      if (d.decision === "deny") {
        const why = /(?:has a limit|moves money[^:]*): pass --amount/.test(d.why) ? `${input.action} ${/has a limit/.test(d.why) ? "has a limit" : "moves money"}: map the tool in the mandate's tool_map with amount_arg and currency_arg` : d.why;
        return refuse(full, "mandate_deny", why, d.rule);
      }
      if (cut) return refuse(full, "mandate_deny", cut, "log_incomplete");
      // 3b. On behalf of another agent: only stricter than the own decision (RECEIPTS.md, On behalf of another agent).
      let obo: OnBehalfResult | undefined;
      if (forAgent) {
        // The requester's arg_rules (mode both) need the arguments too: the same mapping as for this mandate.
        const peerArgs: { args?: Record<string, unknown>; allowed?: string[] } = callArgs ? { args: callArgs, allowed: allowedArgs } : (() => {
          const ra = ruleArgs(this.toolMap?.get(tool), args);
          return "why" in ra ? {} : { args: ra.args, allowed: [...ra.allowed] };
        })();
        obo = await checkOnBehalf(this.root, this.mandate, { agent: this.agent, requester: forAgent, request: forReq, forCert: this.peerCerts.get(forAgent), ...input, args_sha256, executor_key_sha256: this.executorKey(), args: peerArgs.args, allowedArgs: peerArgs.allowed, money: input.amount === undefined ? moneyArg(args) : undefined, at: started_at, sums: this.sums }, status);
        if (obo.operator_hint) this.log(`for the operator: ${obo.operator_hint}`);
        if (!obo.ok) return refuse(full, obo.code ?? "on_behalf_denied", obo.why, undefined, { on_behalf: { for: forAgent, mode: obo.mode, ...(obo.requester_cert ? { requester_cert: obo.requester_cert } : {}) } });
      }
      if (obo?.sum_keys) full.sum_keys = sum_keys = { ...obo.sum_keys, ...sum_keys };
      // A signed request is good for one call: reserve its nonce only when the call runs.
      const reserveNonceOf = (): string | undefined => (obo?.nonce && !reserveRequest(this.root, obo.nonce, { agent: this.agent, requester: forAgent, action: input.action, by: "gateway" }) ? "the requester's signed request is reserved by another call already (same nonce): ask the requester again" : undefined);
      // A call under a daily limit is written down before it goes out (since 0.24, spend.ts), else a crash or a second
      // gateway on this folder would lower the sum. Observe mode blocks nothing, so it reserves nothing.
      let over: string | undefined;
      const release = () => {
        if (full.reservation !== undefined) this.release(full);
        if (obo?.nonce) releaseRequest(this.root, obo.nonce);
      };
      let overRule: string | undefined; // since 0.31: the rule behind `over`
      const reserve = (): string | undefined => {
        if (!this.o.observe) {
          const s = reserveSpend(this.root, [{ m: this.mandate }, ...(obo?.requester_mandate ? [{ m: obo.requester_mandate, requester: forAgent }] : [])], { agent: this.agent, ...input, ...(forAgent ? { on_behalf_of: forAgent } : {}), started_at, by: "gateway", decision: d.decision, signed_after: d.signed_after, args_sha256, sum_keys }, this.sums);
          if (s.why !== undefined) {
            overRule = s.rule;
            return (over = s.why);
          }
          full.reservation = s.id;
          known.reserved = full;
        }
        const used = reserveNonceOf();
        if (used && full.reservation !== undefined) this.release(full);
        return used;
      };
      if (d.decision === "allow") {
        const used = reserve();
        if (used && !this.o.observe) return block("deny", over ? "mandate_deny" : "requester_unsigned", used, {}, overRule);
        return this.run(id, full, "allow", forward);
      }
      // 4. ask: a signed approval in the approvals folder, reserved for this call.
      // The request's nonce is reserved just before the approval's (review F-7): a request that cannot run never uses
      // up a person's approval.
      let requestUsedWhy: string | undefined;
      const found = this.findApproval({ agent: this.agent, ...input, tool, executor_key_sha256: this.executorKey(), args_sha256, on_behalf_of: forAgent, at: started_at, signed_after: d.signed_after, cert_since: d.cert_since }, () => (requestUsedWhy = reserve()), release);
      if (requestUsedWhy && !this.o.observe) return block("deny", over ? "mandate_deny" : "requester_unsigned", requestUsedWhy, {}, overRule);
      const asked: ReceiptBase = Object.assign(full, { why: stopReason("approval_required", d.rule, found.rejected) }); // the same object: its reservation is given back through it
      if (found.approval) return this.run(id, asked, "ask", forward, found.approval);
      if (this.o.observe) {
        reserve();
        return this.run(id, asked, "ask", forward);
      }
      const request = { agent: this.agent, action: input.action, amount: input.amount, currency: input.currency, args_sha256, tool, args_preview: preview(rawArgs), approvals_dir: this.approvalsDir, ...(forAgent ? { on_behalf_of: forAgent } : {}) };
      const mandatePath = resolve(this.o.mandateFile);
      const outFile = join(this.approvalsDir, `${args_sha256.slice(0, 16)}.json`);
      const shellQuote = (s: string) => shellArg(s, [this.agent, input.action, tool, mandatePath, outFile]) ?? "<a value that is not safe to paste, see approval_request>";
      const cmd = [
        "stet act approve",
        `--agent ${shellQuote(this.agent)}`,
        `--action ${shellQuote(input.action)}`,
        ...(input.amount !== undefined ? [`--amount ${input.amount} --currency ${input.currency}`] : []),
        `--args-sha256 ${args_sha256}`,
        ...(forAgent ? [`--for ${forAgent}`] : []),
        ...(this.mandate.approval_binds?.includes("tool") ? [`--tool ${shellQuote(tool)}`] : []),
        ...(this.mandate.approval_binds?.includes("executor") ? [`--executor-key ${this.executorKey()}`] : []),
        "--by person:<you> --key <your person.pem>",
        `--mandate ${shellQuote(mandatePath)}`,
        `--out ${shellQuote(outFile)}`,
      ].join(" ");
      const none = this.mandate.approvers ? "" : " The mandate lists no approvers, so no approval can count: add approvers to the mandate first.";
      return block("ask", "approval_required", `${d.why}. Nothing ran.${none} An approver runs: ${cmd} Then call the tool again with the same arguments.`, { approval_request: request, command: cmd, ...(found.problems.length ? { approvals_rejected: found.problems } : {}) }, d.rule, found.rejected);
    }
  }

  /** The first approval in the folder that approves this call and could be reserved. Problems of near misses. */
  private findApproval(exp: Parameters<typeof checkApprovalIssues>[2], beforeReserve: () => string | undefined = () => undefined, release: () => void = () => {}): { approval?: unknown; problems: string[]; rejected: RejectedApproval[] } {
    let gate: string | undefined | null = null; // null: not asked yet
    const problems: string[] = [];
    const rejected: RejectedApproval[] = []; // since 0.31, for the receipt: only files that are for this call
    const reject = (bytes: Buffer, doc: unknown, codes: string[]) => {
      const args = (doc as { args_sha256?: unknown }).args_sha256;
      if (typeof args === "string" && /^[0-9a-f]{64}$/.test(args) && args !== exp.args_sha256) return; // a file for another call, such as one that was used
      const a = approvalShapeProblems(doc).length ? undefined : (doc as Approval);
      rejected.push({ sha256: sha(bytes), ...(a && CLAIMED_PERSON.test(a.approver) ? { approver: a.approver } : {}), ...(a ? { nonce: a.nonce } : {}), codes: [...new Set(codes)] });
    };
    let files: string[] = [];
    try {
      // Newest first; every file is looked at up to the cap (review F-7).
      const all = readdirSync(this.approvalsDir).filter((f) => f.endsWith(".json"));
      const mtime = (f: string) => {
        try {
          return statSync(join(this.approvalsDir, f)).mtimeMs;
        } catch {
          return 0;
        }
      };
      files = all.map((f) => [f, mtime(f)] as const).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map((x) => x[0]);
      if (files.length > MAX_APPROVAL_FILES) {
        this.log(`warning: ${files.length} files in ${this.approvalsDir}: only the newest ${MAX_APPROVAL_FILES} are read; remove used approvals`);
        files = files.slice(0, MAX_APPROVAL_FILES);
      }
    } catch {
      return { problems, rejected };
    }
    for (const f of files) {
      const path = join(this.approvalsDir, f);
      let doc: unknown;
      let bytes: Buffer;
      try {
        if (!statSync(path).isFile() || statSync(path).size > MAX_APPROVAL_BYTES) continue;
        bytes = readFileSync(path);
        doc = parseSigned(bytes.toString("utf8"));
      } catch (e) {
        if (e instanceof AmbiguousJson) problems.push(`${f}: ${e.message}`);
        continue;
      }
      const d = doc as { agent?: unknown; action?: unknown };
      if (!doc || typeof doc !== "object" || d.agent !== exp.agent || d.action !== exp.action) continue;
      const p = checkApprovalIssues(this.root, doc, exp, { doc: this.mandate, path: this.o.mandateFile });
      if (p.length) {
        problems.push(`${f}: ${p.map((x) => x.text).join("; ")}`);
        reject(bytes, doc, p.map((x) => x.code));
        continue;
      }
      if (gate === null) {
        approvalNonces(this.root); // before the request is reserved: it throws when the folder cannot be used
        gate = beforeReserve();
      }
      if (gate) return { problems, rejected };
      if (!reserveNonce(this.root, (doc as { nonce: string }).nonce, { agent: exp.agent, action: exp.action, args_sha256: exp.args_sha256, by: "gateway" })) {
        problems.push(`${f}: this approval was reserved by another call already (same nonce)`);
        reject(bytes, doc, ["used"]);
        continue;
      }
      return { approval: doc, problems, rejected };
    }
    if (gate === undefined) release(); // the request was reserved, but no approval: give it back (review N-4)
    return { problems, rejected };
  }

  /** Why the receipt of a call could not be written, checked before the call goes out. The error is for the log only. */
  private logBlocked(): string | undefined {
    const p = this.o.observe ? undefined : logProblem(this.root);
    if (p !== undefined) this.log(`ERROR: a receipt cannot be written: ${p}`);
    return p === undefined ? undefined : "a receipt cannot be written now";
  }

  /** Forward the call, then write its receipt. */
  private async run(id: string | number, r: ReceiptBase, decision: Decision, forward: () => Promise<Response>, approval?: unknown): Promise<Response> {
    // The stop is read again just before the call goes out: the status fetch above may have taken seconds.
    const stop = stopState(this.root);
    if (stop) {
      if (r.reservation !== undefined) this.release(r);
      this.receipt({ ...r, outcome: "blocked", decision: "deny", why: stopReason("stopped", stop.code) });
      this.log(`DENY ${shownName(r.tool)} (${shownName(r.action)}): stopped: ${stop.why}`);
      return toolError(id, "stopped", "deny", stop.why, { code: stop.code });
    }
    // Counted before it runs. Taken off again only for an outcome that spentToday() does not count either.
    const day = today();
    const count = (on: string, amount: string) => this.sums.add(on, r, r.on_behalf_of, amount, r.sum_keys, decision !== "allow");
    if (r.amount !== undefined) count(day, r.amount);
    // A requester has rules of its own (mode both). Without max_calls there is nothing to count.
    if (r.on_behalf_of !== undefined || rateRules(this.mandate.history, r.action).length) this.sums.went(r.action, r.on_behalf_of, Date.parse(r.started_at));
    let res: Response;
    try {
      res = await forward();
    } catch (e) {
      res = unknownAnswer(id, -32603, `stet gateway: upstream failed: ${(e as Error).message}`);
    }
    // The gateway trusts the upstream's own error answer (error); without an answer the call may have run (unknown).
    let outcome: Outcome = "unknown";
    let result_sha256: string | undefined;
    try {
      outcome = UNKNOWN.has(res) ? "unknown" : res.error || res.result?.isError === true ? "error" : "ok";
      result_sha256 = sha(canonical(res.error ? { error: res.error } : res.result ?? null));
    } catch {
      // An answer the gateway cannot read (since 0.24): the call was sent, so its receipt is written with outcome unknown.
      outcome = "unknown";
    }
    if (r.amount !== undefined) {
      if (!countsToday(outcome)) count(day, `-${r.amount}`);
      else if (today() !== day) count(today(), r.amount); // the receipt has the time of the end of the call
    }
    this.receipt({ ...r, outcome, decision, result_sha256, approval });
    if (this.unwritten && r.reservation !== undefined && !countsToday(outcome)) this.release(r); // no receipt will do it
    this.log(`${decision.toUpperCase()} ${shownName(r.tool)} (${shownName(r.action)}${r.amount !== undefined ? ` ${r.amount} ${r.currency}` : ""}): ${outcome}${approval ? `, approved by ${shownName((approval as { approver: string }).approver)}` : ""}`);
    return res;
  }

  /** The call did not run, or it ended with nothing to count: its amount is free again. */
  private release(r: ReceiptBase): void {
    try {
      releaseReservation(this.root, r.reservation!);
    } catch (e) {
      this.log(`ERROR: the reserved amount of ${r.tool} stays and counts: ${(e as Error).message}`);
    }
    r.reservation = undefined;
  }

  private receipt(r: ReceiptBase & { outcome: Outcome; decision: Decision; result_sha256?: string; approval?: unknown }) {
    try {
      recordAction(this.root, {
        agent: this.agent,
        tool: r.tool,
        action: r.action,
        amount: r.amount,
        currency: r.currency,
        argsSha256: r.args_sha256,
        resultSha256: r.result_sha256,
        outcome: r.outcome,
        decision: r.decision,
        approval: r.approval,
        argsChecked: r.args_checked,
        argsRulesSha256: r.args_rules_sha256,
        payeeLists: r.payee_lists,
        sumKeys: r.sum_keys,
        mandateFile: { doc: this.mandate, path: this.o.mandateFile },
        startedAt: r.started_at,
        signer: this.o.key,
        checkedBy: "gateway",
        mandate: { ref: this.o.mandateFile, sha256: this.mandateSha },
        onBehalfOf: r.on_behalf_of,
        onBehalfRequest: r.on_behalf_request,
        statusAsOf: r.status,
        reservation: r.reservation,
        why: r.why,
      });
      this.unwritten = false;
    } catch (e) {
      this.unwritten = !(e instanceof ApprovalNotCounted || e instanceof RequestNotKept || e instanceof ReservationKept);
      // The call happened (or was blocked): never hide a receipt problem.
      this.log(e instanceof ApprovalNotCounted ? `receipt ${e.receipt.id} written, the approval does not count: ${e.problems.join("; ")}` : e instanceof RequestNotKept ? `receipt ${e.receipt.id} written without the requester's signed request: ${e.problems.join("; ")}` : e instanceof ReservationKept ? `ERROR: ${e.message}` : `ERROR: could not write the receipt for ${r.tool}: ${(e as Error).message}`);
    }
  }
}

interface ReceiptBase {
  tool: string;
  action: string;
  on_behalf_of?: string;
  on_behalf_request?: unknown;
  amount?: string;
  currency?: string;
  args_sha256: string;
  started_at: string;
  args_checked?: string[]; // since 0.15: from decide
  args_rules_sha256?: string;
  payee_lists?: Record<string, string>; // since 0.32
  sum_keys?: Record<string, string>; // since 0.28: approval_sum_by
  status?: StatusAsOf; // since 0.21: the revocation list the decision used
  reservation?: string; // since 0.24: the file of this call in .stet/spend (never in the receipt)
  why?: StopReason; // since 0.31: only with decision ask or deny
}

/** At most MAX_REJECTED: first the approvals of a valid form, so that files of junk push none of them out. Then how many there were. */
const rejectedOf = (all: RejectedApproval[] = []): StopReason => {
  const list = [...all.filter((x) => x.nonce !== undefined), ...all.filter((x) => x.nonce === undefined)].slice(0, MAX_REJECTED);
  return { ...(list.length ? { approvals_rejected: list } : {}), ...(all.length > list.length ? { approvals_rejected_total: all.length } : {}) };
};

/** Since 0.31: what the receipt says of a call that the mandate did not simply allow. Codes only (RECEIPTS.md). */
const stopReason = (reason: GatewayReason, rule?: string, rejected?: RejectedApproval[]): StopReason => ({ reason_code: reason, ...(rule !== undefined && rule !== reason ? { reason_rule: rule } : {}), ...rejectedOf(rejected) });

function toolError(id: string | number, reason: GatewayReason, decision: Decision, why: string, extra: Record<string, unknown>): Response {
  const detail = { stet_gateway: { decision, reason, why, ...extra } };
  return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `Blocked by stet gateway (${reason}): ${why}\n${JSON.stringify(detail)}` }] } };
}

function preview(v: unknown): string {
  const t = JSON.stringify(v) ?? "null";
  return t.length > PREVIEW_CHARS ? `${t.slice(0, PREVIEW_CHARS)}… (${t.length} characters; the sha256 covers all of it)` : t;
}

/** A reason in a log line and an answer: a client's own text in it (a tool or argument name of 1 MB) is not sent back in full. */
const MAX_WHY = 4000;
const clip = (s: string) => (s.length > MAX_WHY ? `${s.slice(0, MAX_WHY).replace(/[\ud800-\udbff]$/, "")}… (cut, ${s.length} characters)` : s);

/** A name in a log line: plain names as they are, any other text cleaned, cut and in quotes. */
const shownName = (s: string) => (/^[\w@+:./-]{1,200}$/.test(s) ? s : shownText(s));


// ---------- the proxy ----------

type Id = string | number;
const isRequest = (m: Record<string, unknown>) => typeof m.method === "string" && m.id !== undefined;
const isNotification = (m: Record<string, unknown>) => typeof m.method === "string" && m.id === undefined;
const validId = (id: unknown): id is Id => (typeof id === "string" && id !== "") || (typeof id === "number" && Number.isSafeInteger(id));

/** A method name as a server might read it: NFKC, slash lookalikes as "/", no spaces or invisible characters, lowercase. */
export function looseMethod(m: string): string {
  return m
    .normalize("NFKC")
    .replace(/[\u2044\u2215\u29F8\u2571\u27CB\u3033\u30FB\uFF0F\u2E4A]/g, "/")
    .replace(/[\s\u200B-\u200F\u2060\uFEFF\u00AD]/g, "")
    .toLowerCase();
}

/**
 * What a stopped gateway still sends upstream: what MCP needs to connect and stay connected, the tool list (no
 * effect), and the cancel of a running call. tools/call has its own check with a receipt. Answers to the server's
 * own requests (no method) always pass.
 */
const MAX_SERVER_OPEN = 1000;
const PASS_WHEN_STOPPED = new Set(["initialize", "notifications/initialized", "ping", "tools/list", "notifications/cancelled"]);

/** How long a cancelled call waits for the upstream's answer before it ends as an error (the lock is held meanwhile). */
export const CANCEL_GRACE_MS = 30_000;
/** How long a session that ends waits for calls that are still being checked. */
const CLOSE_WAIT_MS = 5000;
/** How long the last bytes of an upstream process that ended may take to come out of its pipe. */
const LAST_BYTES_MS = 200;

/**
 * One client session: messages from the client go upstream unchanged, except tools/call (checked by the gateway)
 * and tools/list results (filtered with --hide-unmapped). Messages from upstream go to the client unchanged.
 * A checked call goes upstream under its own id (stet-gw-<uuid>), so no client message can end it (review F-2).
 */
export class ProxySession {
  private byUp = new Map<string, { client: Id; done: (m: Response) => void; cancelled?: ReturnType<typeof setTimeout> }>();
  private calls = new Map<Id, string | undefined>(); // client id of a running tools/call -> its upstream id once sent
  private unwanted = new Set<Id>(); // client ids of calls that were cancelled, or whose client is gone, before they went upstream
  private lists = new Set<Id>();
  private serverOpen = new Set<Id>(); // ids of requests the server sent and the client has not answered yet
  private forwarded = new Set<string>(); // client request ids in the gateway's id form (a chained gateway), answered raw
  private asked = new Set<Id>(); // client ids of other requests that wait for the upstream's answer
  private closed = false;
  private downGone = false;
  private ended?: () => void; // after close(): called when the last open call has its receipt
  private gone!: () => void;
  /** The upstream has ended: for --upstream-cmd its process, which may take some seconds after the session closed. */
  readonly upstreamGone = new Promise<void>((ok) => (this.gone = ok));
  lastSeen = Date.now();

  constructor(private g: Gateway, private down: Transport, private up: Transport, private onClosed?: () => void, private cancelGraceMs = g.o.cancelGraceMs ?? CANCEL_GRACE_MS) {}

  async start() {
    this.up.onmessage = (m) => this.fromUp(m as unknown as Record<string, unknown>);
    this.down.onmessage = (m) => {
      this.lastSeen = Date.now();
      this.fromDown(m as unknown as Record<string, unknown>);
    };
    this.up.onclose = () => this.close("upstream closed");
    this.down.onclose = () => {
      this.downGone = true;
      this.close();
    };
    this.up.onerror = (e) => warn(say`stet gateway: upstream: ${e.message}`);
    await this.up.start();
    await this.down.start();
  }

  /** Every open request gets its answer, and every open call its receipt, before the client's side is closed. */
  private close(why = "closed") {
    if (this.closed) return;
    this.closed = true;
    if (this.byUp.size) this.g.log(`${why}: ${this.byUp.size} open call${this.byUp.size === 1 ? "" : "s"} may have run (outcome unknown)`);
    for (const [, p] of this.byUp) p.done(lostAnswer(p.client, why, true));
    this.byUp.clear();
    for (const id of this.asked) void this.answer(lostAnswer(id, why, false));
    this.asked.clear();
    void this.up.close().catch(() => {}).finally(() => this.gone());
    const late = setTimeout(() => this.ended?.(), CLOSE_WAIT_MS); // a call that is still being checked was not sent
    this.ended = () => {
      clearTimeout(late);
      this.ended = undefined;
      for (const id of this.calls.keys()) void this.answer({ jsonrpc: "2.0", id, error: { code: -32603, message: "stet gateway: the session ended before the call was sent" } });
      this.calls.clear();
      void Promise.race([this.answers, sleep(1000)]).then(() => {
        void this.down.close().catch(() => {});
        this.onClosed?.();
      });
    };
    if (!this.calls.size) this.ended();
  }

  private answers: Promise<unknown> = Promise.resolve();
  private answer(m: Response) {
    if (!this.downGone) this.answers = Promise.all([this.answers, this.send(this.down, m)]);
  }

  /** End the session (the client went away, or it was idle too long). */
  end(why = "client closed") {
    this.close(why);
  }

  get busy() {
    return this.calls.size > 0;
  }

  private send(to: Transport, m: unknown): Promise<void> {
    return to.send(m as JSONRPCMessage).catch((e) => warn(say`stet gateway: send failed: ${(e as Error).message}`));
  }

  private refuse(id: unknown, code: number, message: string) {
    if (validId(id)) void this.send(this.down, { jsonrpc: "2.0", id, error: { code, message } });
  }

  /**
   * The local stop (STOP file, STET_STOP) also holds for what is not a tools/call: while stopped, only the methods in
   * PASS_WHEN_STOPPED reach the upstream. Returns why this message is stopped, or undefined.
   */
  private stoppedFor(method: string | undefined): string | undefined {
    if (method !== undefined && PASS_WHEN_STOPPED.has(method)) return undefined;
    const stop = stopped(this.g.root);
    // Not stopped: the last certificate status decides (it is read again in the background, so a revocation is
    // seen without a tools/call, and a registry that is back lifts the block).
    if (!stop) this.g.recheck?.();
    const why = stop ? `(stopped): ${stop}` : this.g.certBlock;
    if (why) this.g.log(`DENY ${method === undefined ? "a response nobody asked for" : JSON.stringify(method.slice(0, 80))} ${why}`);
    return why;
  }

  /** The upstream has the grace time to answer; then the call ends as unknown, and the next one of the queue can run. */
  private grace(upId: string, why: string) {
    const p = this.byUp.get(upId);
    if (!p || p.cancelled) return;
    p.cancelled = setTimeout(() => {
      if (this.byUp.get(upId) !== p) return;
      this.byUp.delete(upId);
      p.done(unknownAnswer(p.client, -32800, `${why}; the upstream did not answer within ${Math.round(this.cancelGraceMs / 1000)} s`));
    }, this.cancelGraceMs);
    p.cancelled.unref?.();
  }

  /** The connection that waited for these calls is gone (http): nobody can get their answers any more (since 0.24). */
  clientGone(ids: Id[]) {
    for (const id of ids) {
      if (!this.calls.has(id)) continue;
      const upId = this.calls.get(id);
      if (upId === undefined) this.unwanted.add(id);
      else this.grace(upId, "the client disconnected");
    }
  }

  private fromDown(m: Record<string, unknown>) {
    if (Array.isArray(m)) return; // a batch: MCP has none since 2025-06-18, and its members would pass unchecked
    const method = typeof m.method === "string" ? m.method : undefined;
    // Never let anything that may read as tools/call reach the server unchecked (review F-7).
    if (method !== undefined && looseMethod(method) === "tools/call" && !(isRequest(m) && method === "tools/call")) {
      if (isRequest(m)) this.refuse(m.id, -32601, `method not found: ${shownName(method)}`);
      return;
    }
    if (this.closed) return this.refuse(isRequest(m) ? m.id : undefined, -32603, "stet gateway: the session ended");
    if (isRequest(m)) {
      // A request with the id of a running checked call (any method), or an id from the gateway's own space.
      if (this.calls.has(m.id as Id) || (typeof m.id === "string" && this.byUp.has(m.id))) return this.refuse(m.id, -32600, "stet gateway: a tools/call with this id is still running");
      if (method === "tools/call") {
        if (!validId(m.id)) return; // not a request the gateway can answer: never forward it
        return void this.toolCall(m);
      }
      const stop = this.stoppedFor(method);
      if (stop) return this.refuse(m.id, -32000, `Blocked by stet gateway ${stop}`);
      if (method === "tools/list" && this.g.o.hideUnmapped) this.lists.add(m.id as Id);
      if (typeof m.id === "string" && m.id.startsWith("stet-gw-")) this.forwarded.add(m.id);
      if (validId(m.id)) this.asked.add(m.id);
    }
    if (isNotification(m) && this.stoppedFor(method)) return; // a notification has no answer: dropped
    // Not a request and not a notification: an answer to a request the server sent (sampling, elicitation, ping).
    // While stopped only an answer the server waits for passes, once.
    if (method === undefined) {
      const id = m.id as Id | undefined;
      const asked = id !== undefined && this.serverOpen.delete(id);
      if (!asked && this.stoppedFor(undefined)) return;
    }
    if (isNotification(m) && method === "notifications/cancelled") {
      const params = (m.params ?? {}) as { requestId?: Id };
      if (params.requestId !== undefined && this.calls.has(params.requestId)) {
        // The call stays open: the upstream may still do it. Its answer (or the grace time) ends it (review F-1).
        const upId = this.calls.get(params.requestId);
        if (upId === undefined) return void this.unwanted.add(params.requestId); // not sent upstream yet: it never is
        this.grace(upId, "cancelled by the client");
        return void this.send(this.up, { ...m, params: { ...params, requestId: upId } });
      }
      if (params.requestId !== undefined) this.asked.delete(params.requestId);
    }
    void this.send(this.up, m);
  }

  private fromUp(m: Record<string, unknown>) {
    const id = m.id as Id | undefined;
    if (isRequest(m) && validId(id)) {
      this.serverOpen.add(id);
      if (this.serverOpen.size > MAX_SERVER_OPEN) this.serverOpen.delete(this.serverOpen.values().next().value as Id); // the oldest
    }
    if (!isRequest(m) && !isNotification(m) && id !== undefined) {
      if (typeof id === "string" && id.startsWith("stet-gw-") && !this.forwarded.has(id)) {
        const p = this.byUp.get(id);
        if (!p) return; // a late answer to a call that already ended: never to the client raw
        this.byUp.delete(id);
        if (p.cancelled) clearTimeout(p.cancelled);
        return p.done({ ...(m as unknown as Response), id: p.client });
      }
      if (typeof id === "string") this.forwarded.delete(id);
      this.asked.delete(id);
      if (this.lists.delete(id)) {
        const r = m.result as { tools?: { name?: unknown }[] } | undefined;
        if (r && Array.isArray(r.tools)) m = { ...m, result: { ...r, tools: r.tools.filter((t) => typeof t?.name === "string" && this.g.listed(t.name)) } };
      }
    }
    if (!this.closed) void this.send(this.down, m);
  }

  private async toolCall(m: Record<string, unknown>) {
    const id = m.id as Id;
    this.calls.set(id, undefined);
    const forward = () =>
      new Promise<Response>((resolve_) => {
        // Never sent: an error, not an unknown outcome, so a client that went away does not use up the daily limit.
        if (this.closed || this.unwanted.has(id)) return resolve_({ jsonrpc: "2.0", id, error: { code: -32603, message: `stet gateway: ${this.closed ? "the session ended" : "the client cancelled or disconnected"} before the call was sent` } });
        const upId = `stet-gw-${randomUUID()}`;
        // A call may run at most 24 h (RECEIPTS.md): end it before, so its receipt can still be written.
        const timer = setTimeout(() => {
          if (this.byUp.get(upId)?.done !== done) return;
          this.byUp.delete(upId);
          done(unknownAnswer(id, -32001, "stet gateway: the upstream did not answer within 23 h"));
        }, CALL_TIMEOUT_MS);
        timer.unref?.();
        const done = (r: Response) => {
          clearTimeout(timer);
          resolve_(r);
        };
        this.byUp.set(upId, { client: id, done });
        this.calls.set(id, upId);
        this.up.send({ ...m, id: upId } as unknown as JSONRPCMessage).catch((e) => {
          this.byUp.delete(upId);
          done(lostAnswer(id, `upstream send failed: ${(e as Error).message}`, true));
        });
      });
    let res: Response;
    try {
      res = await this.g.call(id, m.params, forward);
    } catch (e) {
      res = { jsonrpc: "2.0", id, error: { code: -32603, message: `stet gateway: ${(e as Error).message}` } };
    }
    this.unwanted.delete(id);
    if (this.calls.delete(id)) this.answer(res); // else close() has answered it
    if (!this.calls.size) this.ended?.();
  }
}

/** "node server.js --flag 'a b'" -> ["node", "server.js", "--flag", "a b"]. Quotes and backslashes like a shell; no expansion. */
export function splitCommand(cmd: string): string[] {
  const out: string[] = [];
  let cur = "";
  let has = false;
  let q: '"' | "'" | undefined;
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i]!;
    if (q) {
      if (c === q) q = undefined;
      else if (c === "\\" && q === '"' && i + 1 < cmd.length) cur += cmd[++i];
      else cur += c;
    } else if (c === '"' || c === "'") {
      q = c;
      has = true;
    } else if (c === "\\" && i + 1 < cmd.length) {
      cur += cmd[++i];
      has = true;
    } else if (/\s/.test(c)) {
      if (has || cur) out.push(cur);
      cur = "";
      has = false;
    } else {
      cur += c;
      has = true;
    }
  }
  if (q) throw new Error("--upstream-cmd has an unclosed quote");
  if (has || cur) out.push(cur);
  if (!out.length) throw new Error("--upstream-cmd is empty");
  return out;
}

export interface ServeOptions {
  upstreamCmd?: string;
  upstreamUrl?: string;
  listen?: string; // "stdio" (default) or http://127.0.0.1:PORT
  listenToken?: string; // http, since 0.24: clients must send Authorization: Bearer <token>
  maxSessions?: number; // http: at most this many sessions (each has its own upstream); default 8
  sessionIdleMs?: number; // http: close a session without messages for this long; default 30 min
}

export const MAX_SESSIONS = 8;
export const SESSION_IDLE_MS = 30 * 60 * 1000;
const MAX_BODY = 4 * 1024 * 1024;

/**
 * Read a request body (at most 4 MiB). A larger one is read to its end, not kept (up to 64 MiB), so the client gets
 * the answer; then the connection ends (json() below), because the client's next call must not wait behind the rest.
 */
async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 16 * MAX_BODY) break;
    if (size <= MAX_BODY) chunks.push(c as Buffer);
  }
  if (size > MAX_BODY) throw Object.assign(new Error(`the request body is too large (at most ${MAX_BODY} bytes)`), { status: 413 });
  return Buffer.concat(chunks).toString("utf8");
}

/** The upstream transport: a child process (stdio) or a Streamable HTTP endpoint. */
/** The token of --listen-token: one line of 32 or more printable characters, as `openssl rand -hex 32` makes it. */
export function readListenToken(file: string): string {
  const t = readFileSync(file, "utf8").trim();
  if (t.length < 32) throw new Error(`${file} must hold a random token of at least 32 characters (openssl rand -hex 32)`);
  if (t.length > 4096 || !/^[\x21-\x7e]+$/.test(t)) throw new Error(`${file} must hold one token of printable characters without spaces`);
  if (process.platform !== "win32" && statSync(file).mode & 0o077) warn(say`stet gateway: warning: other users of this computer may read or change ${file}, the token of --listen-token: chmod 600 it, and make a new token if they could`);
  return t;
}
/** Compares hashes: the time says nothing about the token or its length. */
function tokenOk(header: string | undefined, token: string): boolean {
  const got = /^bearer +(\S+)$/i.exec(header ?? "")?.[1] ?? "";
  return timingSafeEqual(Buffer.from(sha(got), "hex"), Buffer.from(sha(token), "hex"));
}

/** The connection to the real server. `log` ends when its stderr does, for --upstream-cmd. */
export async function upstreamTransport(o: ServeOptions): Promise<{ up: Transport; log?: Promise<void> }> {
  if (o.upstreamCmd !== undefined === (o.upstreamUrl !== undefined)) throw new Error("pass exactly one of --upstream-cmd or --upstream-url");
  if (o.upstreamCmd !== undefined) {
    const [command, ...args] = splitCommand(o.upstreamCmd);
    const { StdioClientTransport } = await import("@modelcontextprotocol/sdk/client/stdio.js");
    const env = Object.fromEntries(Object.entries(process.env).filter((x): x is [string, string] => typeof x[1] === "string"));
    const up = new StdioClientTransport({ command: command!, args, env, stderr: "pipe" });
    // The SDK waits until every pipe of the process is closed, and a helper process that it started can hold them open.
    const start = up.start.bind(up);
    up.start = async () => {
      await start();
      (up as unknown as { _process?: ChildProcess })._process?.once("exit", () => setTimeout(() => up.onclose?.(), LAST_BYTES_MS));
    };
    return { up, log: relay(up.stderr as Readable, "upstream") };
  }
  const url = new URL(o.upstreamUrl!);
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("--upstream-url must be http(s)://");
  const { StreamableHTTPClientTransport } = await import("@modelcontextprotocol/sdk/client/streamableHttp.js");
  return { up: new StreamableHTTPClientTransport(url) };
}

/** Run the gateway until the client goes away (stdio) or forever (http). */
export async function serveGateway(g: Gateway, o: ServeOptions): Promise<void> {
  const listen = o.listen ?? "stdio";
  process.stderr.on("error", () => {}); // nobody reads the log any more: the gateway goes on
  if (listen === "stdio") {
    const { StdioServerTransport } = await import("@modelcontextprotocol/sdk/server/stdio.js");
    const { up, log } = await upstreamTransport(o);
    const down = new StdioServerTransport();
    await new Promise<void>((ok, fail) => {
      const s = new ProxySession(g, down, up, ok);
      // The client owns both pipes: closing one must end the session, not the process in the middle of a call.
      process.stdout.on("error", () => s.end());
      process.stdin.once("end", () => s.end());
      process.stdin.once("close", () => s.end());
      s.start().catch(fail);
    }).finally(() => Promise.race([log, sleep(2000)])); // its last words, for example why it did not start
    return;
  }
  const u = new URL(listen);
  if (u.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]"].includes(u.hostname) || !u.port) throw new Error("--listen must be stdio or http://127.0.0.1:<port> (loopback only)");
  const { StreamableHTTPServerTransport } = await import("@modelcontextprotocol/sdk/server/streamableHttp.js");
  const { isInitializeRequest, isJSONRPCRequest } = await import("@modelcontextprotocol/sdk/types.js");
  const hosts = [`127.0.0.1:${u.port}`, `localhost:${u.port}`, `[::1]:${u.port}`];
  type Live = { t: InstanceType<typeof StreamableHTTPServerTransport>; s: ProxySession };
  const sessions = new Map<string, Live>();
  let upstreams = 0; // started and not ended yet: this counts against --max-sessions, not the open sessions
  const maxSessions = o.maxSessions ?? MAX_SESSIONS;
  const idleMs = o.sessionIdleMs ?? SESSION_IDLE_MS;
  // Idle sessions end, and so do their upstream processes (review F-3).
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [id, l] of sessions) if (!l.s.busy && now - l.s.lastSeen > idleMs) {
      sessions.delete(id);
      l.s.end("idle");
    }
  }, Math.max(50, Math.min(60_000, Math.floor(idleMs / 2))));
  sweep.unref?.();
  const json = (res: ServerResponse, status: number, message: string) => res.writeHead(status, { "content-type": "application/json", ...(status === 413 ? { connection: "close" } : {}) }).end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32000, message } }));
  const badBody = (res: ServerResponse, e: unknown, text: string) => ((e as { status?: number }).status === 413 ? json(res, 413, (e as Error).message) : json(res, 400, text));
  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      // DNS rebinding: only loopback Host headers, and no foreign Origin.
      const origin = req.headers.origin;
      if (!hosts.includes(String(req.headers.host)) || (origin && !hosts.some((h) => origin === `http://${h}`))) {
        res.writeHead(403).end("forbidden");
        return;
      }
      if (o.listenToken !== undefined && !tokenOk(req.headers.authorization, o.listenToken)) {
        res.setHeader("www-authenticate", "Bearer");
        return json(res, 401, "stet gateway: this listener needs Authorization: Bearer <token> (--listen-token)");
      }
      const sid = req.headers["mcp-session-id"];
      const live = typeof sid === "string" ? sessions.get(sid) : undefined;
      if (live && req.method !== "POST") return void (await live.t.handleRequest(req, res));
      if (live) {
        // Read here, to know which calls wait on this connection when it goes away.
        let body: unknown;
        try {
          body = JSON.parse(await readBody(req));
        } catch (e) {
          return badBody(res, e, "the body is not JSON");
        }
        const ids = (Array.isArray(body) ? body : [body]).flatMap((m) => (m?.method === "tools/call" && validId(m.id) ? [m.id] : []));
        if (ids.length) res.on("close", () => void (res.writableFinished || live.s.clientGone(ids)));
        return void (await live.t.handleRequest(req, res, body));
      }
      if (sid !== undefined || req.method !== "POST") return json(res, 404, "session not found");
      // A new session only for an initialize request: no upstream process for anything else (review F-3).
      let body: unknown;
      try {
        body = JSON.parse(await readBody(req));
      } catch (e) {
        return badBody(res, e, "the body is not a JSON-RPC initialize request");
      }
      if (!body || typeof body !== "object" || Array.isArray(body) || (body as { method?: unknown }).method !== "initialize") return json(res, 400, "no session: send an initialize request first");
      // What the transport refuses, refused here, before an upstream process starts for it.
      const accept = String(req.headers.accept ?? "");
      if (!accept.includes("application/json") || !accept.includes("text/event-stream")) return json(res, 406, "Not Acceptable: Client must accept both application/json and text/event-stream");
      if (String(req.headers["content-type"] ?? "").split(";")[0]!.trim().toLowerCase() !== "application/json") return json(res, 415, "Unsupported Media Type: Content-Type must be application/json");
      if (!isJSONRPCRequest(body) || !isInitializeRequest(body)) return json(res, 400, "the body is not a valid initialize request");
      if (upstreams >= maxSessions) return json(res, 503, `too many sessions (at most ${maxSessions}, counted until the upstream of a closed session has ended): try again in a few seconds`);
      upstreams++;
      let s: ProxySession | undefined;
      const nt = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID(), onsessioninitialized: (id) => void sessions.set(id, { t: nt, s: s! }) });
      try {
        const { up } = await upstreamTransport(o);
        s = new ProxySession(g, nt, up, () => nt.sessionId && sessions.delete(nt.sessionId));
        void s.upstreamGone.then(() => upstreams--);
        await s.start();
        await nt.handleRequest(req, res, body);
      } catch (e) {
        if (s) s.end("start failed");
        else upstreams--;
        throw e;
      }
      // The transport refused the initialize: no session, so the upstream goes too.
      if (!nt.sessionId || !sessions.has(nt.sessionId)) s?.end("initialize refused");
    } catch (e) {
      if (!res.headersSent) res.writeHead(500).end(`stet gateway: ${(e as Error).message}`);
    }
  });
  await new Promise<void>((ok, fail) => {
    server.once("error", fail);
    server.listen(Number(u.port), u.hostname.replace(/^\[|\]$/g, ""), () => ok());
  });
  if (o.listenToken === undefined) warn(say`stet gateway: warning: any program on this machine can open a session on ${listen} and call tools as this agent. Use --listen-token <file>`);
  warn(say`stet gateway: listening on ${listen}`);
  await new Promise<void>(() => {});
}

/** `stet gateway keygen --out <dir>`: gateway.pem (private, 0600) and gateway.pub.pem. */
export function gatewayKeygen(dir: string, gen: () => { privatePem: string; publicPem: string }): { private: string; public: string } {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const priv = join(dir, "gateway.pem");
  const pub = join(dir, "gateway.pub.pem");
  if (existsSync(priv)) throw new Error(`${priv} exists: not overwriting a key`);
  const k = gen();
  writeFileSync(priv, k.privatePem, { mode: 0o600 });
  writeFileSync(pub, k.publicPem);
  return { private: priv, public: pub };
}
