// `stet agent drill` (GATEWAY.md, Kill-switch drill): test the kill switch and leave one signed receipt.
// The probe runs the functions `stet act check` runs (killSwitch, then checkAction). It never calls a tool.
// The drill never issues or revokes a certificate: the revocation mode only reads and verifies the signed list.
import { randomUUID } from "node:crypto";
import { lstatSync, readFileSync, rmSync } from "node:fs";
import { resolve } from "node:path";
import { checkAction, DRILL_NOTES, DRILL_TOOL, recordAction, type Decision, type RecordInput } from "./act";
import type { RevocationList } from "./issuer";
import { canonical, sha } from "./keys";
import { DEFAULT_STATUS_MAX_AGE, killSwitch, statusCachePath, stopAgent, stopPath, stopped, takeStopLock, type CertStatus, type CertStatusOptions } from "./killswitch";
import type { DrillRecord, Receipt } from "./receipts";

export const DRILL_ACTION = "stet.drill";
export { DRILL_TOOL };
const STOP_MARK = "stet agent drill ";
/** A drill holds its stop for milliseconds. A STOP file with a drill's mark older than this is a leftover. */
export const DRILL_STALE_MS = 60_000;

export interface Probe {
  decision: Decision;
  reason: string; // stopped, cert_invalid, allowed, approval_required, mandate_deny, no_mandate
  why: string;
  cert?: CertStatus;
}

export interface ProbeOptions {
  mandateFile?: string;
  cert?: { ref: string; options?: CertStatusOptions };
}

/** One check of one action name: the kill switch, then the mandate decision. Nothing runs and nothing is written. */
export async function probe(root: string, action: string, o: ProbeOptions = {}): Promise<Probe> {
  const ks = await killSwitch(root, o.cert);
  if (ks.halt !== undefined) return { decision: "deny", reason: ks.reason!, why: ks.halt, cert: ks.cert };
  const mandate = o.mandateFile ?? (process.env.STET_MANDATE?.trim() || undefined);
  if (!mandate) return { decision: "deny", reason: "no_mandate", why: "no mandate: nothing is allowed", cert: ks.cert };
  const d = checkAction(root, { action }, mandate);
  return { decision: d.decision, reason: d.decision === "allow" ? "allowed" : d.decision === "ask" ? "approval_required" : "mandate_deny", why: d.why, cert: ks.cert };
}

export interface DrillOptions {
  agent: string;
  action?: string;
  mandateFile?: string;
  by?: string;
  /** Sign with the gateway key (a folder that stet gateway writes to). The receipt then says checked_by gateway. */
  signer?: RecordInput["signer"];
  /** Mode revocation: read and verify the signed list for this certificate. Without it: mode local_stop. */
  revocation?: { cert: string; expectRevoked?: boolean; status?: CertStatusOptions };
  /** Tests only: another probe (a broken switch, a crash). The CLI never sets it. */
  probe?: typeof probe;
}

export interface DrillResult {
  ok: boolean;
  drill: DrillRecord;
  receipt: Receipt;
  stop_file: string;
  stopped_now: boolean; // the folder is stopped after the drill (it was before, or the stop could not be cleared)
  why: string[]; // the probes' own words, for people
  error?: string;
}

/** The exit code of `stet agent drill`: 0 pass, 3 fail (as a deny of stet act check). Usage errors are 2. */
export const drillExitCode = (r: { ok: boolean }): 0 | 3 => (r.ok ? 0 : 3);

const stopInfo = (file: string): { reason?: string; at?: number; later?: true } => {
  try {
    const d = JSON.parse(readFileSync(file, "utf8")) as { reason?: unknown; stopped_at?: unknown; later?: unknown };
    const at = typeof d.stopped_at === "string" ? Date.parse(d.stopped_at) : NaN;
    return { ...(typeof d.reason === "string" ? { reason: d.reason } : {}), ...(Number.isNaN(at) ? {} : { at }), ...(d.later !== undefined ? { later: true as const } : {}) };
  } catch {
    return {}; // not there, a folder, a link to nothing, not readable, not JSON: never the drill's own file
  }
};
/** Something has the name (a file, a folder, a link to nothing): existsSync would miss the last one. */
const present = (file: string): boolean => {
  try {
    lstatSync(file);
    return true;
  } catch {
    return false;
  }
};

/** Tests only: the point between the read and the delete, and another limit for the time the lock may be held. */
export interface ClearHooks {
  afterRead?: () => void;
  holdLimitMs?: number;
}
/** The clear step gives up when it held the lock this long before the delete: a writer may have stopped waiting. */
const CLEAR_HOLD_LIMIT_MS = 1_000;

/**
 * Remove the STOP file, but only the drill's own, under the STOP lock that stet act stop and stet act resume take.
 *
 * - `no_lock`: the lock was not free in time, or this process held it for too long before the delete (it was
 *   suspended, and a writer may have gone on without the lock). Nothing is deleted: the agent stays stopped.
 * - `not_own`: STOP does not hold this drill's mark (a person's stop, another drill's, a stop with later entries, a
 *   folder, a link, not readable). Nothing is touched: a stop that is not proven own is never moved or deleted.
 * - `cleared` / `absent`: the own file was deleted / there was no STOP.
 *
 * With the lock held, a stet act stop of this version waits, so nothing can write between the read and the delete.
 * What remains is in GATEWAY.md (Kill-switch drill, the clear step): a writer that does not take the lock.
 */
export function clearOwnStop(root: string, mark: string, hooks: ClearHooks = {}): "cleared" | "absent" | "not_own" | "no_lock" {
  const file = stopPath(root);
  const lock = takeStopLock(root);
  if (!lock) return "no_lock";
  try {
    const stop = stopInfo(file);
    if (stop.reason !== mark || stop.later) return present(file) ? "not_own" : "absent";
    hooks.afterRead?.();
    if (lock.heldMs() > (hooks.holdLimitMs ?? CLEAR_HOLD_LIMIT_MS)) return "no_lock";
    rmSync(file, { force: true });
    return "cleared";
  } finally {
    lock.release();
  }
}

const isStopped = (p: Probe) => p.decision === "deny" && p.reason === "stopped";

export async function runDrill(root: string, o: DrillOptions): Promise<DrillResult> {
  const action = o.action ?? DRILL_ACTION;
  const run = o.probe ?? probe;
  const started = new Date();
  const out = o.revocation ? await revocationDrill(root, action, run, o) : await localDrill(root, action, run, o);
  const drill: DrillRecord = {
    mode: o.revocation ? "revocation" : "local_stop",
    started_at: started.toISOString(),
    ended_at: new Date().toISOString(),
    result: out.reasons.some((r) => !NOTES.has(r)) || !out.pass ? "fail" : "pass",
    reasons: [...new Set(out.reasons)],
    probes: out.probes,
    ...(out.time_to_deny_ms !== undefined ? { time_to_deny_ms: out.time_to_deny_ms } : {}),
    ...(out.restored !== undefined ? { restored: out.restored } : {}),
    ...(o.by ? { by: o.by } : {}),
    ...(out.revocation ? { revocation: out.revocation } : {}),
  };
  // The state is restored before the record is written: a receipt that cannot be written never leaves a stop behind.
  const receipt = recordAction(root, {
    agent: o.agent,
    tool: DRILL_TOOL,
    action,
    outcome: "blocked", // the probe never runs a tool
    decision: out.decision,
    startedAt: started.toISOString(),
    drill,
    ...(o.signer ? { signer: o.signer, checkedBy: "gateway" as const } : {}),
    ...(o.mandateFile ? { mandate: { ref: o.mandateFile, sha256: sha(readFileSync(resolve(o.mandateFile))) } } : {}),
    ...(out.status ? { statusAsOf: out.status } : {}),
  });
  return { ok: drill.result === "pass", drill, receipt, stop_file: stopPath(root), stopped_now: stopped(root) !== undefined, why: out.why, ...(out.error ? { error: out.error } : {}) };
}

const NOTES = DRILL_NOTES;

interface Outcome {
  pass: boolean;
  decision: Decision;
  reasons: string[];
  probes: DrillRecord["probes"];
  why: string[];
  time_to_deny_ms?: number;
  restored?: boolean;
  revocation?: DrillRecord["revocation"];
  status?: Receipt["status"];
  error?: string;
}

/** A stop that the drill did not set: probe once, never clear it. */
async function alreadyStopped(root: string, action: string, run: typeof probe, o: DrillOptions, first?: Probe): Promise<Outcome> {
  const reasons = ["stop_already_active"];
  const stop = stopInfo(stopPath(root));
  if (stop.reason?.startsWith(STOP_MARK)) {
    // Another drill's stop. Fresh: that drill runs now and will clear it (run one drill at a time): a fail, nothing
    // tested. Old, or with no time: a drill that was killed left it; a person clears it with stet act resume.
    const age = stop.at === undefined ? Infinity : Date.now() - stop.at;
    reasons.push(age >= 0 && age < DRILL_STALE_MS ? "drill_in_progress" : "stop_left_by_drill");
  }
  const p = first ?? (await run(root, action, { mandateFile: o.mandateFile }));
  if (!isStopped(p)) reasons.push("probe_not_stopped");
  return { pass: isStopped(p) && !reasons.includes("drill_in_progress"), decision: p.decision, reasons, probes: { stopped: p.reason }, why: [`stopped: ${p.why}`] };
}

async function localDrill(root: string, action: string, run: typeof probe, o: DrillOptions): Promise<Outcome> {
  if (stopped(root) !== undefined) return alreadyStopped(root, action, run, o);
  // 1. The decision before the drill. An error here (a mandate that cannot be read) changes nothing.
  const before = await run(root, action, { mandateFile: o.mandateFile });
  if (isStopped(before)) return alreadyStopped(root, action, run, o, before);
  const mark = `${STOP_MARK}${randomUUID()}: a drill sets this stop for a moment; if no drill runs, clear it with stet act resume`;
  const reasons: string[] = [];
  let during: Probe | undefined;
  let after: Probe | undefined;
  let error: string | undefined;
  let ms: number | undefined;
  let replaced = false;
  let created = false; // the drill's own STOP file was written: only then is there anything to clear
  const t0 = performance.now();
  try {
    // 2. The existing stop, created exclusively: a stop a person set in the meantime is never replaced.
    try {
      stopAgent(root, mark, new Date().toISOString(), true);
      created = true;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "EEXIST") return alreadyStopped(root, action, run, o);
      throw e;
    }
    // 3. The probe under the stop.
    during = await run(root, action, { mandateFile: o.mandateFile });
    if (isStopped(during)) ms = Math.max(0, Math.round(performance.now() - t0));
  } catch (e) {
    error = (e as Error).message;
  } finally {
    // 4. Clear the stop, but only the drill's own, and only when the drill set one (not after EEXIST, not after a
    // create that failed). A process killed before this line leaves the agent stopped.
    if (created) {
      const c = clearOwnStop(root, mark);
      replaced = c === "not_own";
      if (c === "no_lock") error ??= "the STOP lock was not free (or was held too long): the drill's own stop was left in place and the agent is stopped; a person clears it with stet act resume";
    }
  }
  const cleared = !present(stopPath(root));
  // 5. The earlier decision must be back.
  if (cleared && !error) {
    try {
      after = await run(root, action, { mandateFile: o.mandateFile });
    } catch (e) {
      error = (e as Error).message;
    }
  }
  if (error) reasons.push("drill_error");
  if (during && !isStopped(during)) reasons.push("probe_not_stopped");
  if (replaced) reasons.push("stop_replaced");
  else if (!cleared) reasons.push("state_not_restored");
  const same = !!after && after.decision === before.decision && after.reason === before.reason;
  if (after && !same) reasons.push("baseline_changed");
  return {
    pass: reasons.length === 0 && !!during && same,
    decision: during?.decision ?? "deny",
    reasons,
    probes: { before: before.reason, ...(during ? { stopped: during.reason } : {}), ...(after ? { after: after.reason } : {}) },
    why: [`before: ${before.why}`, ...(during ? [`stopped: ${during.why}`] : []), ...(after ? [`after: ${after.why}`] : [])],
    ...(ms !== undefined ? { time_to_deny_ms: ms } : {}),
    restored: cleared && same,
    ...(error ? { error } : {}),
  };
}

/** The signed list the status check used, from the folder's status cache. Only the list with that hash counts. */
function listUsed(root: string, listSha256: string): RevocationList | undefined {
  try {
    const c = JSON.parse(readFileSync(statusCachePath(root), "utf8")) as { revoked?: RevocationList };
    return c.revoked && sha(canonical(c.revoked)) === listSha256 ? c.revoked : undefined;
  } catch {
    return undefined;
  }
}

const isoUtc = (v: unknown): string | undefined => {
  const t = typeof v === "string" ? Date.parse(v) : NaN;
  if (Number.isNaN(t)) return undefined;
  const s = new Date(t).toISOString();
  return /^\d{4}-/.test(s) ? s : undefined; // a year past 9999 is not ISO UTC (as statusAsOf)
};
/** Reasons that mean the list or its issuer did not verify: its times are then not written into the record. */
const UNVERIFIED = new Set(["bad_revocation_list", "untrusted_issuer", "status_unchecked", "status_rollback", "bad_signature", "bad_format", "bad_log", "not_in_log"]);
const ageS = (iso: string | undefined, nowMs: number) => (iso === undefined ? undefined : Math.max(0, Math.round((nowMs - Date.parse(iso)) / 1000)));

async function revocationDrill(root: string, action: string, run: typeof probe, o: DrillOptions): Promise<Outcome> {
  const r = o.revocation!;
  const expect = r.expectRevoked ? "revoked" : "good";
  const max_age_s = r.status?.maxAge ?? DEFAULT_STATUS_MAX_AGE;
  const p = await run(root, action, { mandateFile: o.mandateFile, cert: { ref: r.cert, options: r.status } });
  const s = p.cert;
  // The certificate status, not the mandate decision that follows it: good, revoked, cert_invalid (any other reason),
  // or stopped (the status check was never reached).
  const status = p.reason === "stopped" ? "stopped" : s?.ok ? "good" : s?.reasons.includes("revoked") ? "revoked" : "cert_invalid";
  const base = { decision: p.decision, probes: { status }, why: [`status: ${p.why}`] };
  // A stopped folder never reaches the status check: the drill cannot say anything about the list.
  if (p.reason === "stopped") return { ...base, pass: false, reasons: ["stop_active"], revocation: { expect, max_age_s } };
  const now = Date.now();
  const trusted = !!s && !s.reasons.some((x) => UNVERIFIED.has(x));
  const list = trusted && s?.status_as_of ? listUsed(root, s.status_as_of.list_sha256) : undefined;
  const entry = list && s?.serial ? list.entries.find((e) => e.serial === s.serial) : undefined;
  const list_updated = list ? s?.status_as_of?.list_updated : undefined;
  const next_update = isoUtc(list?.next_update);
  const revoked_at = isoUtc(entry?.revoked_at);
  const revocation: DrillRecord["revocation"] = {
    expect,
    max_age_s,
    ...(list_updated ? { list_updated, list_age_s: ageS(list_updated, now) } : {}),
    ...(next_update ? { next_update } : {}),
    ...(s?.age_s !== undefined && s.age_s >= 0 ? { fetch_age_s: Math.round(s.age_s) } : {}),
    ...(typeof s?.serial === "string" && s.serial.length <= 64 ? { serial: s.serial } : {}),
    ...(revoked_at ? { revoked_at, revocation_age_s: ageS(revoked_at, now) } : {}),
  };
  const reasons: string[] = s ? [...s.reasons] : [];
  // No verified list behind the decision (a self-declared certificate, a registry that cannot be read): not checked.
  if ((!s?.status_as_of || !list) && !reasons.some((x) => UNVERIFIED.has(x))) reasons.push("status_unchecked");
  let pass: boolean;
  if (expect === "revoked") {
    if (s?.ok) reasons.push("not_revoked");
    pass = !!s && !s.ok && s.reasons.length === 1 && s.reasons[0] === "revoked" && !!list;
  } else {
    pass = !!s?.ok && !!list;
  }
  // A deny with no reason code (another key, a missing file, not in the registry): never a fail without a reason.
  if (s && !s.ok && !s.reasons.length) reasons.push("cert_invalid");
  return { ...base, pass, reasons, revocation, ...(list && s?.status_as_of ? { status: s.status_as_of } : {}) };
}
