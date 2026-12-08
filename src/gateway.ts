// stet gateway (GATEWAY.md): an MCP proxy that runs the mandate check outside the agent. It forwards every
// message unchanged except tools/call: kill switch, tool -> action, decide, signed approval for ask, then the
// upstream call and a signed `act` receipt (checked_by: gateway). The agent cannot skip a check it does not run.
// SECURITY CODE: the checks here decide whether a tool call reaches the real server.
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { join, resolve } from "node:path";
import { randomUUID, type KeyObject } from "node:crypto";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { ApprovalNotCounted, checkApproval, decide, loadMandate, recordAction, reserveNonce, spentToday, type Decision, type MandateDoc, type Outcome } from "./act";
import { AGENT_ID_RE } from "./agentcert";
import { stetDir } from "./config";
import { canonical, publicPemOf, sha } from "./keys";
import { certStatus, stopped, type CertStatusOptions } from "./killswitch";
import { ensureKeys } from "./receipts";
import { today } from "./spec";

const AMOUNT_RE = /^\d+(?:\.\d{1,8})?$/;
const CURRENCY_RE = /^[A-Z]{3}$/;
const MAX_APPROVAL_FILES = 1000;
const MAX_APPROVAL_BYTES = 64 * 1024;
const PREVIEW_CHARS = 4000;
const CALL_TIMEOUT_MS = 23 * 3600 * 1000;

/** Reason codes of a blocked call (GATEWAY.md). */
export type GatewayReason = "stopped" | "cert_invalid" | "mandate_changed" | "bad_arguments" | "mapped_action" | "mandate_deny" | "approval_required" | "upstream_closed";

export interface ToolMapEntry {
  action: string;
  amount_arg?: string;
  currency_arg?: string;
}

/** The mandate's optional tool_map. undefined when absent; throws when it is malformed (never a silent fallback). */
export function parseToolMap(v: unknown, where = "mandate"): Map<string, ToolMapEntry> | undefined {
  if (v === undefined) return undefined;
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error(`${where}: tool_map must be an object { "<tool>": { "action": "..." } }`);
  const out = new Map<string, ToolMapEntry>();
  for (const [tool, e] of Object.entries(v as Record<string, unknown>)) {
    if (!e || typeof e !== "object" || Array.isArray(e)) throw new Error(`${where}: tool_map.${tool} must be an object`);
    const x = e as Record<string, unknown>;
    for (const k of Object.keys(x)) if (!["action", "amount_arg", "currency_arg"].includes(k)) throw new Error(`${where}: tool_map.${tool}: unknown field ${k}`);
    if (typeof x.action !== "string" || !x.action) throw new Error(`${where}: tool_map.${tool}.action must be a non-empty string`);
    for (const k of ["amount_arg", "currency_arg"]) if (x[k] !== undefined && (typeof x[k] !== "string" || !x[k])) throw new Error(`${where}: tool_map.${tool}.${k} must be a non-empty string`);
    if ((x.amount_arg === undefined) !== (x.currency_arg === undefined)) throw new Error(`${where}: tool_map.${tool}: amount_arg and currency_arg go together`);
    out.set(tool, { action: x.action, amount_arg: x.amount_arg as string | undefined, currency_arg: x.currency_arg as string | undefined });
  }
  return out;
}

export type Mapped = { ok: true; action: string; amount?: string; currency?: string } | { ok: false; reason: GatewayReason; why: string; action: string };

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
}

/** A tool result or a JSON-RPC error from upstream, as one response message. */
type Response = { jsonrpc: "2.0"; id: string | number; result?: Record<string, unknown>; error?: { code: number; message: string; data?: unknown } };

export class Gateway {
  readonly root: string;
  readonly mandate: MandateDoc;
  readonly mandateSha: string;
  readonly toolMap?: Map<string, ToolMapEntry>;
  readonly approvalsDir: string;
  agent = "";
  private gatewayPub?: string;
  private lock = new RwLock();
  private log: (line: string) => void;

  private constructor(readonly o: GatewayOptions) {
    this.root = resolve(o.root);
    const bytes = readFileSync(resolve(o.mandateFile));
    this.mandate = loadMandate(o.mandateFile).doc;
    this.mandateSha = sha(bytes);
    this.toolMap = parseToolMap((JSON.parse(bytes.toString("utf8")) as Record<string, unknown>).tool_map, o.mandateFile);
    this.approvalsDir = resolve(o.approvalsDir ?? join(stetDir(this.root), "approvals", "inbox"));
    this.log = o.log ?? ((l) => process.stderr.write(`stet gateway: ${l}\n`));
    if (o.key) this.gatewayPub = publicPemOf(o.key);
  }

  /** Load the mandate and check the certificate once. A bad status at start only logs: every call then denies. */
  static async open(o: GatewayOptions): Promise<Gateway> {
    const g = new Gateway(o);
    ensureKeys(g.root);
    mkdirSync(g.approvalsDir, { recursive: true });
    // `stet receipts verify` in this folder then accepts the gateway's lines too.
    if (g.gatewayPub) writeFileSync(join(stetDir(g.root), "keys", "gateway.pub.pem"), g.gatewayPub);
    const s = await g.status();
    const agent = o.agent ?? s.agent ?? (AGENT_ID_RE.test(o.cert) ? o.cert : undefined);
    if (!agent || !AGENT_ID_RE.test(agent)) throw new Error("cannot tell the agent id from the certificate: pass --agent agent:<domain>/<name>");
    g.agent = agent;
    if (!s.ok) g.log(`warning: every call will be denied until this is fixed: ${s.why}`);
    else if (s.mandate_sha256 !== undefined && s.mandate_sha256 !== g.mandateSha) g.log(`warning: --mandate is not the certificate's mandate (sha256 ${g.mandateSha.slice(0, 12)}… vs ${s.mandate_sha256.slice(0, 12)}…): every call will be denied`);
    if (g.mandate.human_approval_over !== undefined && !g.mandate.approvers) g.log("warning: the mandate has human_approval_over but no approvers: no signed approval can count, so every ask is blocked (add approvers, RECEIPTS.md, Signed approvals)");
    if (o.observe) g.log("observe mode: calls run whatever the mandate says (the kill switch still stops them); receipts keep the real decision");
    return g;
  }

  private status() {
    return certStatus(this.root, this.o.cert, { ...this.o.status, ...(this.gatewayPub ? { gatewayKey: this.gatewayPub } : {}) });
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
    const p = (params && typeof params === "object" && !Array.isArray(params) ? params : {}) as { name?: unknown; arguments?: unknown };
    if (typeof p.name !== "string" || !p.name) return { jsonrpc: "2.0", id, error: { code: -32602, message: "tools/call needs params.name" } };
    const tool = p.name;
    const rawArgs = p.arguments === undefined ? {} : p.arguments;
    const argsOk = !!rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs);
    const args = (argsOk ? rawArgs : {}) as Record<string, unknown>;
    const args_sha256 = sha(canonical(rawArgs ?? null));
    const mapped = argsOk ? mapTool(this.toolMap, tool, args) : ({ ok: false, reason: "bad_arguments", action: this.toolMap?.get(tool)?.action ?? tool, why: "params.arguments must be an object" } as Mapped);
    // Calls with an amount run one at a time: the daily sum and the approval order need it (GATEWAY.md, Limits).
    const alone = mapped.ok && mapped.amount !== undefined;
    return this.lock.run(alone, async () => {
      const started_at = new Date().toISOString();
      const base = { tool, action: mapped.action, args_sha256, started_at };
      const block = (decision: Decision, reason: GatewayReason, why: string, extra: Record<string, unknown> = {}) => {
        const money = mapped.ok && mapped.amount !== undefined ? { amount: mapped.amount, currency: mapped.currency } : {};
        this.receipt({ ...base, ...money, outcome: "blocked", decision });
        this.log(`${decision.toUpperCase()} ${tool} (${mapped.action}): ${reason}: ${why}`);
        return toolError(id, reason, decision, why, extra);
      };
      // 1. Kill switch: also in observe mode.
      const stop = stopped(this.root);
      if (stop) return block("deny", "stopped", stop);
      const s = await this.status();
      if (!s.ok) return block("deny", "cert_invalid", s.why, { cert: { reasons: s.reasons, serial: s.serial } });
      if (s.agent !== undefined && s.agent !== this.agent) return block("deny", "cert_invalid", `the certificate is for ${s.agent}, this gateway acts for ${this.agent}`);
      if (s.mandate_sha256 !== undefined && s.mandate_sha256 !== this.mandateSha) return block("deny", "mandate_changed", "--mandate is not the certificate's mandate (sha256 differs)");
      let now: string;
      try {
        now = sha(readFileSync(resolve(this.o.mandateFile)));
      } catch {
        now = "";
      }
      if (now !== this.mandateSha) return block("deny", "mandate_changed", "the mandate file changed since the gateway started: restart the gateway");
      // 2. Mapping and arguments. In observe mode a deny is recorded, not enforced.
      if (!mapped.ok) return this.o.observe ? this.run(id, base, "deny", forward) : block("deny", mapped.reason, mapped.why);
      // 3. Decide, with the same code as stet act check.
      const input = { action: mapped.action, amount: mapped.amount, currency: mapped.currency };
      const spent = input.amount !== undefined ? spentToday(this.root, input.action, input.currency) : "0";
      const d = decide(this.mandate, input, today(), spent);
      const full = { ...base, amount: input.amount, currency: input.currency };
      if (d.decision === "deny") {
        const why = /has a limit: pass --amount/.test(d.why) ? `${input.action} has a limit: map the tool in the mandate's tool_map with amount_arg and currency_arg` : d.why;
        return this.o.observe ? this.run(id, full, "deny", forward) : block("deny", "mandate_deny", why);
      }
      if (d.decision === "allow") return this.run(id, full, "allow", forward);
      // 4. ask: a signed approval in the approvals folder, reserved for this call.
      const found = this.findApproval({ agent: this.agent, ...input, args_sha256, at: started_at });
      if (found.approval) return this.run(id, full, "ask", forward, found.approval);
      if (this.o.observe) return this.run(id, full, "ask", forward);
      const request = { agent: this.agent, action: input.action, amount: input.amount, currency: input.currency, args_sha256, tool, args_preview: preview(rawArgs), approvals_dir: this.approvalsDir };
      const cmd = [
        "stet act approve",
        `--agent ${this.agent}`,
        `--action ${shellQuote(input.action)}`,
        ...(input.amount !== undefined ? [`--amount ${input.amount} --currency ${input.currency}`] : []),
        `--args-sha256 ${args_sha256}`,
        "--by person:<you> --key <your person.pem>",
        `--mandate ${shellQuote(resolve(this.o.mandateFile))}`,
        `--out ${shellQuote(join(this.approvalsDir, `${args_sha256.slice(0, 16)}.json`))}`,
      ].join(" ");
      const none = this.mandate.approvers ? "" : " The mandate lists no approvers, so no approval can count: add approvers to the mandate first.";
      return block("ask", "approval_required", `${d.why}. Nothing ran.${none} An approver runs: ${cmd} Then call the tool again with the same arguments.`, { approval_request: request, command: cmd, ...(found.problems.length ? { approvals_rejected: found.problems } : {}) });
    });
  }

  /** The first approval in the folder that approves this call and could be reserved. Problems of near misses. */
  private findApproval(exp: Parameters<typeof checkApproval>[2]): { approval?: unknown; problems: string[] } {
    const problems: string[] = [];
    let files: string[] = [];
    try {
      files = readdirSync(this.approvalsDir).filter((f) => f.endsWith(".json")).sort().slice(0, MAX_APPROVAL_FILES);
    } catch {
      return { problems };
    }
    for (const f of files) {
      const path = join(this.approvalsDir, f);
      let doc: unknown;
      try {
        if (!statSync(path).isFile() || statSync(path).size > MAX_APPROVAL_BYTES) continue;
        doc = JSON.parse(readFileSync(path, "utf8"));
      } catch {
        continue;
      }
      const d = doc as { agent?: unknown; action?: unknown };
      if (!doc || typeof doc !== "object" || d.agent !== exp.agent || d.action !== exp.action) continue;
      const p = checkApproval(this.root, doc, exp, this.o.mandateFile);
      if (p.length) {
        problems.push(`${f}: ${p.join("; ")}`);
        continue;
      }
      if (!reserveNonce(this.root, (doc as { nonce: string }).nonce, { agent: exp.agent, action: exp.action, args_sha256: exp.args_sha256, by: "gateway" })) {
        problems.push(`${f}: this approval was reserved by another call already (same nonce)`);
        continue;
      }
      return { approval: doc, problems };
    }
    return { problems };
  }

  /** Forward the call, then write its receipt. */
  private async run(id: string | number, r: ReceiptBase, decision: Decision, forward: () => Promise<Response>, approval?: unknown): Promise<Response> {
    let res: Response;
    try {
      res = await forward();
    } catch (e) {
      res = { jsonrpc: "2.0", id, error: { code: -32603, message: `stet gateway: upstream failed: ${(e as Error).message}` } };
    }
    const outcome: Outcome = res.error || res.result?.isError === true ? "error" : "ok";
    const result_sha256 = sha(canonical(res.error ? { error: res.error } : res.result ?? null));
    this.receipt({ ...r, outcome, decision, result_sha256, approval });
    this.log(`${decision.toUpperCase()} ${r.tool} (${r.action}${r.amount !== undefined ? ` ${r.amount} ${r.currency}` : ""}): ${outcome}${approval ? `, approved by ${(approval as { approver: string }).approver}` : ""}`);
    return res;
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
        mandateFile: this.o.mandateFile,
        startedAt: r.started_at,
        signer: this.o.key,
        checkedBy: "gateway",
        mandate: { ref: this.o.mandateFile, sha256: this.mandateSha },
      });
    } catch (e) {
      // The call happened (or was blocked): never hide a receipt problem.
      this.log(e instanceof ApprovalNotCounted ? `receipt ${e.receipt.id} written, the approval does not count: ${e.problems.join("; ")}` : `ERROR: could not write the receipt for ${r.tool}: ${(e as Error).message}`);
    }
  }
}

interface ReceiptBase {
  tool: string;
  action: string;
  amount?: string;
  currency?: string;
  args_sha256: string;
  started_at: string;
}

function toolError(id: string | number, reason: GatewayReason, decision: Decision, why: string, extra: Record<string, unknown>): Response {
  const detail = { stet_gateway: { decision, reason, why, ...extra } };
  return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `Blocked by stet gateway (${reason}): ${why}\n${JSON.stringify(detail)}` }] } };
}

function preview(v: unknown): string {
  const t = JSON.stringify(v) ?? "null";
  return t.length > PREVIEW_CHARS ? `${t.slice(0, PREVIEW_CHARS)}… (${t.length} characters; the sha256 covers all of it)` : t;
}

const shellQuote = (s: string) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`);

// ---------- the proxy ----------

const isRequest = (m: Record<string, unknown>) => typeof m.method === "string" && m.id !== undefined;
const isNotification = (m: Record<string, unknown>) => typeof m.method === "string" && m.id === undefined;

/**
 * One client session: messages from the client go upstream unchanged, except tools/call (checked by the gateway)
 * and tools/list results (filtered with --hide-unmapped). Messages from upstream go to the client unchanged.
 */
export class ProxySession {
  private pending = new Map<string | number, (m: Response) => void>();
  private calls = new Set<string | number>(); // tools/call ids in the gateway now
  private lists = new Set<string | number>();
  private closed = false;

  constructor(private g: Gateway, private down: Transport, private up: Transport, private onClosed?: () => void) {}

  async start() {
    this.up.onmessage = (m) => this.fromUp(m as unknown as Record<string, unknown>);
    this.down.onmessage = (m) => this.fromDown(m as unknown as Record<string, unknown>);
    this.up.onclose = () => this.close("upstream closed");
    this.down.onclose = () => this.close();
    this.up.onerror = (e) => process.stderr.write(`stet gateway: upstream: ${e.message}\n`);
    await this.up.start();
    await this.down.start();
  }

  private close(why?: string) {
    if (this.closed) return;
    this.closed = true;
    for (const [id, done] of this.pending) done({ jsonrpc: "2.0", id, error: { code: -32603, message: `stet gateway: ${why ?? "closed"}` } });
    this.pending.clear();
    void this.up.close().catch(() => {});
    void this.down.close().catch(() => {});
    this.onClosed?.();
  }

  /** End the session (the client went away). */
  end() {
    this.close("client closed");
  }

  private send(to: Transport, m: unknown) {
    to.send(m as JSONRPCMessage).catch((e) => process.stderr.write(`stet gateway: send failed: ${(e as Error).message}\n`));
  }

  private fromDown(m: Record<string, unknown>) {
    if (isRequest(m) && m.method === "tools/call") {
      const id = m.id as string | number;
      if (this.calls.has(id) || this.pending.has(id)) return this.send(this.down, { jsonrpc: "2.0", id, error: { code: -32600, message: "stet gateway: a tools/call with this id is still running" } });
      return void this.toolCall(m);
    }
    // Never let anything else named like tools/call reach the server unchecked: another case, or a notification.
    if (typeof m.method === "string" && m.method.toLowerCase() === "tools/call") {
      if (isRequest(m)) this.send(this.down, { jsonrpc: "2.0", id: m.id, error: { code: -32601, message: `method not found: ${m.method}` } });
      return;
    }
    if (isRequest(m) && m.method === "tools/list" && this.g.o.hideUnmapped) this.lists.add(m.id as string | number);
    // The client cancels a checked call: forward, and end the call with an error (its receipt says error).
    if (isNotification(m) && m.method === "notifications/cancelled") {
      const rid = (m.params as { requestId?: string | number } | undefined)?.requestId;
      const done = rid !== undefined ? this.pending.get(rid) : undefined;
      if (done) {
        this.pending.delete(rid!);
        done({ jsonrpc: "2.0", id: rid!, error: { code: -32800, message: "cancelled by the client" } });
      }
    }
    this.send(this.up, m);
  }

  private fromUp(m: Record<string, unknown>) {
    const id = m.id as string | number | undefined;
    if (!isRequest(m) && !isNotification(m) && id !== undefined) {
      const done = this.pending.get(id);
      if (done) {
        this.pending.delete(id);
        return done(m as unknown as Response);
      }
      if (this.lists.delete(id)) {
        const r = m.result as { tools?: { name?: unknown }[] } | undefined;
        if (r && Array.isArray(r.tools)) m = { ...m, result: { ...r, tools: r.tools.filter((t) => typeof t?.name === "string" && this.g.listed(t.name)) } };
      }
    }
    this.send(this.down, m);
  }

  private async toolCall(m: Record<string, unknown>) {
    const id = m.id as string | number;
    this.calls.add(id);
    const forward = () =>
      new Promise<Response>((resolve_) => {
        if (this.closed) return resolve_({ jsonrpc: "2.0", id, error: { code: -32603, message: "stet gateway: upstream closed" } });
        // A call may run at most 24 h (RECEIPTS.md): end it before, so its receipt can still be written.
        const timer = setTimeout(() => {
          if (this.pending.get(id) !== done) return;
          this.pending.delete(id);
          done({ jsonrpc: "2.0", id, error: { code: -32001, message: "stet gateway: the upstream did not answer within 23 h" } });
        }, CALL_TIMEOUT_MS);
        timer.unref?.();
        const done = (r: Response) => {
          clearTimeout(timer);
          resolve_(r);
        };
        this.pending.set(id, done);
        this.up.send(m as unknown as JSONRPCMessage).catch((e) => {
          this.pending.delete(id);
          done({ jsonrpc: "2.0", id, error: { code: -32603, message: `stet gateway: upstream send failed: ${(e as Error).message}` } });
        });
      });
    let res: Response;
    try {
      res = await this.g.call(id, m.params, forward);
    } catch (e) {
      res = { jsonrpc: "2.0", id, error: { code: -32603, message: `stet gateway: ${(e as Error).message}` } };
    }
    this.calls.delete(id);
    if (!this.closed) this.send(this.down, res);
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
}

/** The upstream transport: a child process (stdio) or a Streamable HTTP endpoint. */
export async function upstreamTransport(o: ServeOptions): Promise<Transport> {
  if (o.upstreamCmd !== undefined === (o.upstreamUrl !== undefined)) throw new Error("pass exactly one of --upstream-cmd or --upstream-url");
  if (o.upstreamCmd !== undefined) {
    const [command, ...args] = splitCommand(o.upstreamCmd);
    const { StdioClientTransport } = await import("@modelcontextprotocol/sdk/client/stdio.js");
    const env = Object.fromEntries(Object.entries(process.env).filter((x): x is [string, string] => typeof x[1] === "string"));
    return new StdioClientTransport({ command: command!, args, env, stderr: "inherit" });
  }
  const url = new URL(o.upstreamUrl!);
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("--upstream-url must be http(s)://");
  const { StreamableHTTPClientTransport } = await import("@modelcontextprotocol/sdk/client/streamableHttp.js");
  return new StreamableHTTPClientTransport(url);
}

/** Run the gateway until the client goes away (stdio) or forever (http). */
export async function serveGateway(g: Gateway, o: ServeOptions): Promise<void> {
  const listen = o.listen ?? "stdio";
  if (listen === "stdio") {
    const { StdioServerTransport } = await import("@modelcontextprotocol/sdk/server/stdio.js");
    const up = await upstreamTransport(o);
    const down = new StdioServerTransport();
    await new Promise<void>((ok, fail) => {
      const s = new ProxySession(g, down, up, ok);
      process.stdin.once("end", () => s.end());
      process.stdin.once("close", () => s.end());
      s.start().catch(fail);
    });
    return;
  }
  const u = new URL(listen);
  if (u.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]"].includes(u.hostname) || !u.port) throw new Error("--listen must be stdio or http://127.0.0.1:<port> (loopback only)");
  const { StreamableHTTPServerTransport } = await import("@modelcontextprotocol/sdk/server/streamableHttp.js");
  const hosts = [`127.0.0.1:${u.port}`, `localhost:${u.port}`, `[::1]:${u.port}`];
  const sessions = new Map<string, InstanceType<typeof StreamableHTTPServerTransport>>();
  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      // DNS rebinding: only loopback Host headers, and no foreign Origin.
      const origin = req.headers.origin;
      if (!hosts.includes(String(req.headers.host)) || (origin && !hosts.some((h) => origin === `http://${h}`))) {
        res.writeHead(403).end("forbidden");
        return;
      }
      const sid = req.headers["mcp-session-id"];
      let t = typeof sid === "string" ? sessions.get(sid) : undefined;
      if (!t) {
        if (sid !== undefined || req.method !== "POST") {
          res.writeHead(404, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32001, message: "session not found" } }));
          return;
        }
        const nt = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID(), onsessioninitialized: (id) => void sessions.set(id, nt) });
        t = nt;
        const up = await upstreamTransport(o);
        await new ProxySession(g, nt, up, () => nt.sessionId && sessions.delete(nt.sessionId)).start();
      }
      await t.handleRequest(req, res);
    } catch (e) {
      if (!res.headersSent) res.writeHead(500).end(`stet gateway: ${(e as Error).message}`);
    }
  });
  await new Promise<void>((ok, fail) => {
    server.once("error", fail);
    server.listen(Number(u.port), u.hostname.replace(/^\[|\]$/g, ""), () => ok());
  });
  process.stderr.write(`stet gateway: listening on ${listen}\n`);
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
