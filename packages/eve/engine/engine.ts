// The Stet checks for one tool call of an eve agent, on a folder. No rule lives here: act.ts decides, spend.ts holds
// amounts, receipts.ts writes the log. The folder is local, or a copy of the shared database (postgres.ts).
// SECURITY CODE (rope 1): each error must end as "the call does not run".
import { createHmac, createPublicKey } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { type Decision, mandateFromBytes, type MandateDoc, type Outcome, recordAction, reserveSpend, checkAction } from "../../../src/act";
import { argsHash, ARGS_UNHASHABLE, mapTool, moneyArg, ruleArgs } from "../../../src/gateway";
import { privateKeyFromPem, sha } from "../../../src/keys";
import { stopped } from "../../../src/killswitch";
import { parseMandate, type ToolMapEntry } from "../../../src/mandate";
import { releaseReservation } from "../../../src/spend";

export interface Mandate {
  agent: string;
  bytes: Buffer;
  sha256: string;
  doc: MandateDoc;
  toolMap?: Map<string, ToolMapEntry>;
  asks: boolean; // a call of this mandate can wait for a person
}

/** The mandate as the file has it: two spaces, one line end. The receipts name the hash of these bytes. */
export function readMandate(value: unknown): Mandate {
  const bytes = Buffer.from(typeof value === "string" ? value : `${JSON.stringify(value, null, 2)}\n`);
  const m = parseMandate(bytes.toString("utf8"), "mandate");
  if (!m.agent) throw new Error('Stet: the mandate needs "agent", for example "agent:example.com/support"');
  const no = (what: string) => new Error(`Stet: ${what} in the mandate does not work in the eve extension yet. Use stet gateway for it`);
  if (m.approvers !== undefined) throw no('"approvers" (signed approvals)');
  if (m.on_behalf !== undefined || m.on_behalf_actions !== undefined || m.on_behalf_requires_signature !== undefined) throw no('"on_behalf"');
  if (JSON.stringify(m.arg_rules_raw ?? {}).includes('"certified_agent"')) throw no('the rule "certified_agent"');
  if (m.history !== undefined) throw no('the field "history"');
  if (JSON.stringify(m.arg_rules_raw ?? {}).includes('"payee_list"')) throw no('the rule "payee_list"');
  const doc = mandateFromBytes(bytes, "mandate");
  const asks = m.human_approval_over !== undefined || !!m.limits?.some((l) => l.approval_over !== undefined || l.once_by !== undefined) || JSON.stringify(m.arg_rules_raw ?? {}).includes('"on_fail":"ask"');
  return { agent: m.agent, bytes, sha256: sha(bytes), doc, toolMap: m.tool_map, asks };
}

interface CallState {
  v: 1;
  tool: string;
  action: string;
  amount?: string;
  currency?: string;
  args_sha256: string;
  started_at: string;
  reservation?: string;
  signed_after?: string;
  args_checked?: string[];
  args_rules_sha256?: string;
  sum_keys?: Record<string, string>;
  mandate_sha256: string;
  decision?: Decision;
  approver?: string;
  approved_now?: true; // the person answered, and the check after the answer has not run yet
  cleared?: true; // the last check let it run. Without it the call never ran
  waits?: true; // it started and waits for a sign-in: eve starts it once more after that
}

// An open call has a file with what Stet needs at its end. A call that ended has an empty mark in the folder of its day:
// the days are in the names, because the times of files in a new copy say nothing.
export const callFile = (callKey: string) => `.stet/eve/open/${sha(callKey)}.json`;
const ENDED = ".stet/eve/ended";
const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);
const DAY_MS = 24 * 3600_000;
const KEEP_DAYS = 3;
const LOST_MS = 23 * 3600_000; // before its amount stops counting (24 h)
const WAIT_MS = 30 * DAY_MS;
const LATE_DAYS = 365; // eve keeps an approval for ever. A call that Stet closed itself must not run with it later

function writeFile(root: string, path: string, text: string): void {
  const f = join(root, path);
  mkdirSync(dirname(f), { recursive: true });
  writeFileSync(`${f}.tmp`, text, { mode: 0o600 });
  renameSync(`${f}.tmp`, f);
}

const ended = (root: string, callKey: string): boolean => {
  const dir = join(root, ENDED);
  return existsSync(dir) && readdirSync(dir).some((d) => existsSync(join(dir, d, sha(callKey))));
};

function readState(root: string, callKey: string): CallState | undefined {
  const f = join(root, callFile(callKey));
  if (!existsSync(f)) return undefined;
  const s = JSON.parse(readFileSync(f, "utf8")) as CallState;
  if (s.v !== 1) throw new Error("the state of this call is from another version of @stetdev/eve");
  return s;
}

const writeState = (root: string, callKey: string, s: CallState): void => writeFile(root, callFile(callKey), `${JSON.stringify(s)}\n`);

const markEnded = (root: string, callKey: string): void => markFile(root, sha(callKey), 0);

function markFile(root: string, name: string, days: number): void {
  writeFile(root, `${ENDED}/${day(Date.now() + days * DAY_MS)}/${name}`, "");
  rmSync(join(root, `.stet/eve/open/${name}.json`), { force: true });
}

/** Old marks go. A call that was free to run yesterday and never told its end gets the receipt "unknown", one that waits for a person has 30 days. */
function tidy(root: string, agent: string, callKey: string): void {
  const marks = join(root, ENDED);
  const oldest = day(Date.now() - KEEP_DAYS * DAY_MS);
  if (existsSync(marks)) for (const d of readdirSync(marks)) if (d < oldest) rmSync(join(marks, d), { recursive: true });
  const open = join(root, ".stet/eve/open");
  if (!existsSync(open)) return;
  for (const n of readdirSync(open)) {
    if (!n.endsWith(".json") || n === `${sha(callKey)}.json`) continue; // this call decides about itself
    const s = JSON.parse(readFileSync(join(open, n), "utf8")) as CallState;
    if (s.v !== 1 || Date.now() - Date.parse(s.started_at) < (s.cleared && !s.waits ? LOST_MS : WAIT_MS)) continue;
    writeReceipt(root, agent, s, "unknown");
    markFile(root, n.slice(0, -".json".length), LATE_DAYS);
  }
}

/** The folder with the signing key from the environment. The secret for sum_keys comes from the same key, so each copy has the same one. */
export function prepareFolder(root: string, keyPem: string): void {
  const key = privateKeyFromPem(keyPem, { allowP256: false });
  const dir = join(root, ".stet/keys");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const der = key.export({ type: "pkcs8", format: "der" });
  const put = (n: string, text: string | Buffer, mode: number) => {
    const f = join(dir, n);
    if (existsSync(f)) {
      if (readFileSync(f, "utf8") !== text.toString()) throw new Error(`Stet: STET_KEY is not the key that this log was started with (${n})`);
    } else writeFileSync(f, text, { mode, flag: "wx" });
  };
  put("private.pem", key.export({ type: "pkcs8", format: "pem" }), 0o600);
  put("public.pem", createPublicKey(key).export({ type: "spki", format: "pem" }), 0o644);
  put("sum.key", `${createHmac("sha256", der).update("stet-eve:sum.key:v1").digest("base64")}\n`, 0o600);
}

/** The secret files are on the disk only while `fn` runs: a process that is stopped from outside cannot clean up. */
export function withKeys<T>(root: string, keyPem: string, fn: () => T): T {
  try {
    prepareFolder(root, keyPem);
    return fn();
  } finally {
    for (const n of ["private.pem", "sum.key"]) rmSync(join(root, ".stet/keys", n), { force: true });
  }
}

/** free: the call can run now. An "ask" is free after the person said yes. */
export type Answer = { decision: Decision; why: string; free?: boolean };
export interface Call {
  callKey: string;
  tool: string;
  args: Record<string, unknown>;
  /** This process knows that the call did not start after its last check. It counts only for a call without an amount, such as a code mode program: eve checks that twice, also after an approval. */
  notStarted?: boolean;
}

/** Is this tool in the mandate at all? */
export const listed = (m: Mandate, tool: string): boolean => !!m.toolMap?.has(tool) || m.doc.actions.includes(tool) || [...(m.toolMap?.values() ?? [])].some((e) => e.action === tool);

/** `crm__refund_charge` or `Refund_Charge` for a listed `refund_charge`: nobody meant to leave that one out. */
export const looksListed = (m: Mandate, tool: string): boolean => {
  const last = (t: string) => t.toLowerCase().split("__").at(-1);
  return [...(m.toolMap?.keys() ?? []), ...m.doc.actions].some((t) => last(t) === last(tool));
};

/** Before the call, and once more after a person approved it. */
export function checkCall(root: string, m: Mandate, c: Call): Answer {
  if (ended(root, c.callKey)) return { decision: "deny", why: "this call ended already" };
  const last = readState(root, c.callKey);
  // The call was free to run, and eve asks again with no new answer of a person: after a crash eve can run a call twice.
  // The money of the first run may be gone, so it stays counted, and this is a new call.
  const again = !!last?.cleared && !last.approved_now && !last.waits && !(c.notStarted && last.amount === undefined);
  if (again) {
    writeReceipt(root, m.agent, last!, "unknown");
    rmSync(join(root, callFile(c.callKey)));
  }
  const before = again ? undefined : last;
  // Not run yet: the amount that the first check of this same call holds must not count against itself.
  if (before?.reservation) releaseReservation(root, before.reservation);
  tidy(root, m.agent, c.callKey);
  let args_sha256: string;
  try {
    args_sha256 = argsHash(c.args);
  } catch {
    args_sha256 = ARGS_UNHASHABLE;
  }
  const now = new Date().toISOString();
  const mapped = mapTool(m.toolMap, c.tool, c.args);
  const amount = mapped.ok ? mapped.amount : undefined;
  const currency = mapped.ok ? mapped.currency : undefined;
  const base: CallState = { v: 1, tool: c.tool, action: mapped.action, amount, currency, args_sha256, started_at: now, mandate_sha256: m.sha256, ...(before?.approver ? { approver: before.approver } : {}) };
  // It started, stopped for a sign-in and does not go on now. Nobody knows what it did before the sign-in.
  const closeFirst = () => {
    if (last?.waits) writeReceipt(root, m.agent, { ...last, reservation: undefined }, "unknown");
  };
  const deny = (why: string): Answer => {
    closeFirst();
    recordAction(root, { agent: m.agent, tool: c.tool, action: mapped.action, amount, currency, argsSha256: args_sha256, outcome: "blocked", decision: "deny", mandate: { ref: "mandate.json", sha256: m.sha256 } });
    markEnded(root, c.callKey);
    return { decision: "deny", why };
  };
  const stop = stopped(root);
  if (stop) return deny(stop);
  if (args_sha256 === ARGS_UNHASHABLE) return deny("the arguments are nested too deep");
  if (last && (last.args_sha256 !== args_sha256 || last.tool !== c.tool)) return deny("the arguments of this call changed after the first check");
  if (again && last!.approver) return deny("a person approved this call and it started already, but nobody knows how it ended. Look first if it worked");
  if (!mapped.ok) return deny(mapped.why);
  const entry = m.toolMap?.get(c.tool);
  if (!entry?.amount_arg && m.doc.actions.includes(mapped.action)) {
    const money = moneyArg(c.args);
    if (money !== undefined) return deny(money === "" ? "the arguments are too deep or too large to check for money names" : `argument ${JSON.stringify(money)} looks like money, but ${c.tool} is not in tool_map with amount_arg and currency_arg`);
  }
  const named = ruleArgs(entry, c.args);
  if ("why" in named) return deny(named.why);
  const d = checkAction(root, { action: mapped.action, amount, currency, args: named.args, allowedArgs: [...named.allowed], args_sha256 }, { doc: m.doc, path: "mandate.json", bytes: m.bytes });
  if (d.decision === "deny") return deny(d.why);
  // After an approval: the person knew of the payments that the first check saw, not of later ones.
  if (before?.approver && d.signed_after !== undefined && !(Date.parse(before.signed_after ?? "") >= Date.parse(d.signed_after))) {
    return deny("after the person was asked, another call for the same thing went out. The person did not know of it");
  }
  if (last?.waits && d.decision === "ask" && !before?.approver) {
    closeFirst();
    rmSync(join(root, callFile(c.callKey)));
    return checkCall(root, m, c); // a new call, for a person to look at
  }
  const signed_after = before?.approver ? before.signed_after : d.signed_after;
  const held = reserveSpend(root, [{ m: m.doc }], { agent: m.agent, action: mapped.action, amount, currency, decision: d.decision, signed_after, started_at: now, by: "act check", args_sha256, ...(d.sum_keys ? { sum_keys: d.sum_keys } : {}) });
  if (held.why) return deny(held.why);
  const free = d.decision === "allow" || !!before?.approver;
  writeState(root, c.callKey, { ...base, decision: d.decision, ...(free ? { cleared: true as const } : {}), reservation: held.id, signed_after, args_checked: d.args_checked, args_rules_sha256: d.args_rules_sha256, sum_keys: d.sum_keys });
  return { decision: d.decision, why: d.why, free };
}

/** A person said yes: who it was. The second check and the receipt use it. */
export function approveCall(root: string, callKey: string, approver: string): void {
  const s = readState(root, callKey);
  if (!s) throw new Error("Stet does not wait for an approval of this call");
  if (s.cleared && s.approver) return; // the same answer once more: the call is free to run already, or it ran
  writeState(root, callKey, { ...s, approver, approved_now: true });
}

/**
 * The turn pauses for a person. eve's own record says which calls did not start yet: they are not free to run until the
 * next check. And which ones stopped in the middle for a sign-in: eve starts those once more. `at`: the time of the
 * pause. A state that is newer belongs to a later check, and a late message must not change it.
 */
export function pauseCalls(root: string, at: Date, calls: { notStarted: string[]; signIn: string[] }): void {
  const free = (k: string) => {
    const s = readState(root, k);
    return s?.cleared && Date.parse(s.started_at) <= at.getTime() ? s : undefined;
  };
  for (const k of calls.notStarted) {
    const s = free(k);
    if (!s) continue;
    const { cleared: _, waits: __, ...rest } = s;
    writeState(root, k, rest);
  }
  for (const k of calls.signIn) {
    const s = free(k);
    if (s) writeState(root, k, { ...s, waits: true });
  }
}

/** The call starts. After "ask" that is a surprise: eve had an older approval. Whatever happens now, it ran. */
export function startCall(root: string, callKey: string): void {
  const s = readState(root, callKey);
  if (s && !s.cleared) writeState(root, callKey, { ...s, cleared: true });
}

/** The call ended: its receipt, once. False: Stet did not check this call, or its receipt is in the log already. */
export function endCall(root: string, agent: string, callKey: string, outcome: Outcome, result?: string): boolean {
  const s = readState(root, callKey);
  if (!s) return false;
  writeReceipt(root, agent, s, outcome, result);
  markEnded(root, callKey);
  return true;
}

function writeReceipt(root: string, agent: string, s: CallState, outcome: Outcome, result?: string): void {
  recordAction(root, {
    agent,
    tool: s.tool,
    action: s.action,
    amount: s.amount,
    currency: s.currency,
    argsSha256: s.args_sha256,
    ...(result !== undefined ? { result } : {}),
    // Not cleared: it waited for a person until the end, so it never ran.
    outcome: s.cleared || outcome === "ok" ? outcome : "blocked",
    decision: s.approver ? "ask" : (s.decision ?? "ask"),
    ...(s.approver ? { approvedBy: s.approver } : {}),
    startedAt: s.started_at,
    ...(s.args_checked ? { argsChecked: s.args_checked, argsRulesSha256: s.args_rules_sha256 } : {}),
    ...(s.sum_keys ? { sumKeys: s.sum_keys } : {}),
    mandate: { ref: "mandate.json", sha256: s.mandate_sha256 },
    ...(s.reservation ? { reservation: s.reservation } : {}),
  });
}

export { stopAgent, resumeAgent } from "../../../src/killswitch";
