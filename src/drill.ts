// `stet agent drill` (GATEWAY.md, Kill-switch drill): test the kill switch and leave one signed receipt.
// The probe runs the functions `stet act check` runs (killSwitch, then checkAction). It never calls a tool.
// The drill never issues or revokes a certificate: the revocation mode only reads and verifies the signed list.
import { randomUUID } from "node:crypto";
import { linkSync, lstatSync, readFileSync, renameSync, rmSync } from "node:fs";
import { checkAction, DRILL_NOTES, DRILL_TOOL, loadMandateBytes, recordAction, type Decision, type RecordInput } from "./act";
import type { RevocationList } from "./issuer";
import { canonical, sha } from "./keys";
import { besideStop, clearingPath, DEFAULT_STATUS_MAX_AGE, killSwitch, seenCaches, stopPath, stopped, type CertStatus, type CertStatusOptions } from "./killswitch";
import type { DrillRecord, Receipt } from "./receipts";
import { writeInside } from "./safefs";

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
  mandateFile?: string | ReturnType<typeof loadMandateBytes>;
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

/** lstat, or undefined: never follows a link, never opens the file, so a FIFO or a device cannot make it wait. */
const lst = (file: string) => {
  try {
    return lstatSync(file, { bigint: true });
  } catch {
    return undefined;
  }
};
/** Something has the name (a file, a folder, a link to nothing): existsSync would miss the last one. */
const present = (file: string): boolean => lst(file) !== undefined;

/** What a STOP file says. Only a small regular file is read: anything else is never the drill's own file. */
const stopInfo = (file: string): { reason?: string; at?: number; later?: true } => {
  try {
    const st = lst(file);
    if (!st?.isFile() || st.size > 65536n) return {};
    const d = JSON.parse(readFileSync(file, "utf8")) as { reason?: unknown; stopped_at?: unknown; later?: unknown };
    const at = typeof d.stopped_at === "string" ? Date.parse(d.stopped_at) : NaN;
    return { ...(typeof d.reason === "string" ? { reason: d.reason } : {}), ...(Number.isNaN(at) ? {} : { at }), ...(d.later !== undefined ? { later: true as const } : {}) };
  } catch {
    return {};
  }
};

/** The drill's own stop: a file with a name only this drill knows, and the same file under the name STOP. */
export interface OwnStop {
  path: string; // .stet/agent/STOP.drill-<id>
  text: string; // what the drill wrote into it
}

/**
 * Set the drill's stop: write the own file, then give it the name STOP with a hard link. A link never replaces a
 * name that is there (EEXIST): then nothing is set and undefined comes back. The same when a STOP.clearing or a stop
 * next to a link (besideStop) is there. STOP and the own file are one file (one inode), which is how the clear step knows its own stop without trusting what the file says. `temporary` tells
 * stet act stop that this stop goes away again: a person's stop never relies on it (killswitch.ts, stopHolds).
 */
export function setOwnStop(root: string, mark: string, at = new Date().toISOString()): OwnStop | undefined {
  const file = stopPath(root);
  if (present(clearingPath(root)) || besideStop(root)) return undefined;
  const path = `${file}.drill-${randomUUID()}`;
  const text = JSON.stringify({ v: 1, type: "stet-stop", stopped_at: at, reason: mark, temporary: true }, null, 2) + "\n";
  writeInside(root, path, text, { exclusive: true }); // never through a link: the drill then fails, and stops nothing
  try {
    linkSync(path, file);
  } catch (e) {
    rmSync(path, { force: true });
    if ((e as NodeJS.ErrnoException).code === "EEXIST") return undefined;
    throw e;
  }
  return { path, text };
}

/** Tests only: the points between the steps of the clear step (a kill, or a stop a person sets at that moment). */
export interface ClearHooks {
  afterCheck?: () => void;
  afterMove?: () => void;
  afterLink?: () => void;
}

/**
 * Clear the drill's own stop, and only that. A person's stop (stet act stop) takes no lock and does not wait, so
 * this step must be safe without that person's help.
 *
 * "Own" means: the file named STOP is the very file the drill made (same device and inode as the own file), it is
 * a regular file, and it still has the bytes the drill wrote. stet act stop since 0.24 puts a new file in place
 * (another inode), or empties this one on a full disk; 0.23 writes into the file: all are "not own".
 *
 * 1. Check STOP in place. Not own: touch nothing of it (`not_own`), or `absent` when the name is free.
 * 2. Own: move STOP to STOP.clearing, one fixed name that counts as a stop for every reader (killswitch.ts,
 *    readStops). The move takes whatever has the name STOP at that instant. When a STOP.clearing is there already,
 *    nothing is moved: it may hold a person's stop.
 * 3. Check what was moved. Own: delete it (`cleared`). Not own (a stop that took the name between 1 and 2): link it
 *    back to STOP, and only then delete STOP.clearing (`not_own`). When the link fails, STOP.clearing stays.
 *
 * So a person's stop has the name STOP or STOP.clearing at every instant: a drill killed at any step leaves the
 * agent stopped until stet act resume.
 *
 * What remains is in GATEWAY.md (Kill-switch drill, the clear step).
 */
export function clearOwnStop(root: string, own: OwnStop, hooks: ClearHooks = {}): "cleared" | "absent" | "not_own" {
  const file = stopPath(root);
  const isOwn = (name: string): boolean => {
    const a = lst(name);
    const b = lst(own.path);
    if (!a?.isFile() || !b?.isFile() || a.dev !== b.dev || a.ino !== b.ino) return false;
    try {
      return b.size === BigInt(Buffer.byteLength(own.text)) && readFileSync(own.path, "utf8") === own.text; // the same file as `name`, under the name only this drill knows
    } catch {
      return false;
    }
  };
  const dropOwnName = () => rmSync(own.path, { force: true });
  if (!isOwn(file)) {
    dropOwnName(); // when STOP is this inode with another text (0.23 wrote into it), the name STOP keeps the file
    return present(file) ? "not_own" : "absent";
  }
  hooks.afterCheck?.();
  const moved = clearingPath(root);
  const left = () => (present(file) || present(moved) ? "not_own" : "absent");
  let done = false;
  try {
    if (!present(moved)) (renameSync(file, moved), (done = true));
  } catch {}
  if (!done) {
    dropOwnName();
    return left(); // STOP went away, or was not moved: nothing was changed
  }
  hooks.afterMove?.();
  if (isOwn(moved)) {
    rmSync(moved, { force: true });
    dropOwnName();
    return "cleared";
  }
  done = false;
  try {
    linkSync(moved, file);
    done = true;
  } catch {} // STOP is taken again, or no link is possible: the stop stays as STOP.clearing
  hooks.afterLink?.();
  if (done) rmSync(moved, { force: true });
  dropOwnName();
  return left();
}

const isStopped = (p: Probe) => p.decision === "deny" && p.reason === "stopped";

export async function runDrill(root: string, o: DrillOptions): Promise<DrillResult> {
  const action = o.action ?? DRILL_ACTION;
  const run = o.probe ?? probe;
  const started = new Date();
  // One read: every probe decides with the mandate whose hash is in the receipt.
  const mandate = o.mandateFile ? loadMandateBytes(o.mandateFile) : undefined;
  const out = o.revocation ? await revocationDrill(root, action, run, o, mandate) : await localDrill(root, action, run, mandate);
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
    ...(o.mandateFile ? { mandate: { ref: o.mandateFile, sha256: sha(mandate!.bytes) } } : {}),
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
async function alreadyStopped(root: string, action: string, run: typeof probe, mandateFile: ProbeOptions["mandateFile"], first?: Probe): Promise<Outcome> {
  const reasons = ["stop_already_active"];
  const stop = stopInfo(besideStop(root) ?? (present(stopPath(root)) ? stopPath(root) : clearingPath(root)));
  // With `later` entries a person stopped the agent on top of the drill: that is a person's stop, not a drill's.
  if (stop.reason?.startsWith(STOP_MARK) && !stop.later) {
    // Another drill's stop. Fresh: that drill runs now and will clear it (run one drill at a time): a fail, nothing
    // tested. Old, or with no time: a drill that was killed left it; a person clears it with stet act resume.
    const age = stop.at === undefined ? Infinity : Date.now() - stop.at;
    reasons.push(age >= 0 && age < DRILL_STALE_MS ? "drill_in_progress" : "stop_left_by_drill");
  }
  const p = first ?? (await run(root, action, { mandateFile }));
  if (!isStopped(p)) reasons.push("probe_not_stopped");
  return { pass: isStopped(p) && !reasons.includes("drill_in_progress"), decision: p.decision, reasons, probes: { stopped: p.reason }, why: [`stopped: ${p.why}`] };
}

async function localDrill(root: string, action: string, run: typeof probe, mandateFile: ProbeOptions["mandateFile"]): Promise<Outcome> {
  if (stopped(root) !== undefined) return alreadyStopped(root, action, run, mandateFile);
  // 1. The decision before the drill. An error here (a mandate that cannot be read) changes nothing.
  const before = await run(root, action, { mandateFile });
  if (isStopped(before)) return alreadyStopped(root, action, run, mandateFile, before);
  const mark = `${STOP_MARK}${randomUUID()}: a drill sets this stop for a moment and clears it itself`;
  const reasons: string[] = [];
  let during: Probe | undefined;
  let after: Probe | undefined;
  let error: string | undefined;
  let ms: number | undefined;
  let replaced = false;
  let own: OwnStop | undefined; // the drill's own STOP file was set: only then is there anything to clear
  const t0 = performance.now();
  try {
    // 2. The drill's own file under the name STOP (a hard link): a stop that is there is never replaced.
    own = setOwnStop(root, mark);
    if (!own) return alreadyStopped(root, action, run, mandateFile);
    // 3. The probe under the stop.
    during = await run(root, action, { mandateFile });
    if (isStopped(during)) ms = Math.max(0, Math.round(performance.now() - t0));
  } catch (e) {
    error = (e as Error).message;
  } finally {
    // 4. Clear the stop, but only the drill's own, and only when the drill set one (not after EEXIST, not after a
    // create that failed). A process killed before this line leaves the agent stopped.
    if (own) replaced = clearOwnStop(root, own) === "not_own" || besideStop(root) !== undefined;
  }
  const cleared = !present(stopPath(root)) && !present(clearingPath(root)) && !besideStop(root);
  // 5. The earlier decision must be back.
  if (cleared && !error) {
    try {
      after = await run(root, action, { mandateFile });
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

/** The signed list the status check used, from the folder's status caches (one file per registry). Only the list with that hash counts. */
function listUsed(root: string, listSha256: string): RevocationList | undefined {
  const seen = seenCaches(root);
  return "caches" in seen ? seen.caches.map((c) => c.revoked).find((l) => l && sha(canonical(l)) === listSha256) : undefined;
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

async function revocationDrill(root: string, action: string, run: typeof probe, o: DrillOptions, mandateFile: ProbeOptions["mandateFile"]): Promise<Outcome> {
  const r = o.revocation!;
  const expect = r.expectRevoked ? "revoked" : "good";
  const max_age_s = r.status?.maxAge ?? DEFAULT_STATUS_MAX_AGE;
  const p = await run(root, action, { mandateFile, cert: { ref: r.cert, options: r.status } });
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
