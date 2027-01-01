// Reservations (since 0.24, RECEIPTS.md, "Reserved amounts"): one small file per call under a daily limit, made before
// the call goes out and removed when its receipt is in the log. A crash or a client that goes away leaves the file, and
// it counts for its UTC day, as a call with outcome unknown does, and on the next day while the call may still run.
// todaySpend (act.ts) is the only reader that adds up.
// The files are not signed: who can write the folder can add one (that only blocks) or delete one, like the log itself.
import { randomUUID } from "node:crypto";
import { constants, fsyncSync, fstatSync, lstatSync, readdirSync, readFileSync, readlinkSync, renameSync, unlinkSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { AMOUNT_RE } from "./bounds";
import { ignoreLines, stetDir } from "./config";
import { makeDir, refuseLinks, withFile, writeAll } from "./safefs";
import { addDays, today } from "./spec";

export interface Reservation {
  v: 1;
  type: "stet-reservation";
  agent: string;
  action: string;
  amount?: string; // since 0.32 missing with currency: a call without an amount under a rule with max_calls
  currency?: string;
  on_behalf_of?: string;
  started_at: string; // ISO time in UTC
  by: "gateway" | "act check" | "deal";
  pid?: number; // the gateway process that waits for the answer, on `host`
  host?: string; // computerId()
  args_sha256?: string; // since 0.28: the same call again waits for a person while nobody knows how this one ended
  sum_keys?: Record<string, string>; // since 0.28: approval_sum_by
  approved?: true; // since 0.28: a person approved this call, so it is in no sum of approval_sum_by of this agent
}

const KEYS = ["v", "type", "agent", "action", "amount", "currency", "on_behalf_of", "started_at", "by", "pid", "host", "args_sha256", "sum_keys", "approved"];
const NAME = /^(\d{4}-\d{2}-\d{2})\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$/;
/** A reservation's id: its file name without .json. */
export const RESERVATION_ID = /^\d{4}-\d{2}-\d{2}\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_BYTES = 4096; // of an action
const MAX_FILE = 32 * 1024; // with 8 names of approval_sum_by
const MAX_FILES = 10_000; // files of one day that are read
/** A call may run at most 24 h (act.ts, MAX_CALL_MS). */
const DAY_MS = 24 * 3600_000;

export const spendDir = (root: string) => join(stetDir(root), "spend");
const fileOf = (root: string, id: string) => join(spendDir(root), `${id}.json`);

const FOR_A_PERSON = "This is for a person, not for an agent:";

/** Since 0.28: the form of `sum_keys`, in a receipt and in a reservation. */
export const sumKeysOk = (v: unknown): v is Record<string, string> => !!v && typeof v === "object" && !Array.isArray(v) && Object.values(v).every((x) => typeof x === "string" && /^hmac-sha256:[0-9a-f]{64}$/.test(x));

function read(root: string, file: string): Reservation | undefined {
  let text: string | undefined;
  try {
    text = withFile(root, file, constants.O_RDONLY, (fd) => (fstatSync(fd).size > MAX_FILE ? undefined : readFileSync(fd, "utf8")));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined; // its call just ended
    throw e;
  }
  const x = text === undefined ? undefined : (JSON.parse(text) as Record<string, unknown> | null);
  const s = (v: unknown, max: number) => typeof v === "string" && v.length > 0 && v.length <= max;
  if (!x || typeof x !== "object" || Object.keys(x).some((k) => !KEYS.includes(k)) || x.v !== 1 || x.type !== "stet-reservation") throw new Error("not a reservation of Stet");
  if (!s(x.agent, 1024) || !s(x.action, MAX_BYTES) || ((x.amount !== undefined || x.currency !== undefined) && (!s(x.currency, 3) || typeof x.amount !== "string" || !AMOUNT_RE.test(x.amount)))) throw new Error("not a reservation of Stet");
  if (x.on_behalf_of !== undefined && !s(x.on_behalf_of, 1024)) throw new Error("not a reservation of Stet");
  if (!s(x.started_at, 40) || Number.isNaN(Date.parse(x.started_at as string))) throw new Error("not a reservation of Stet");
  if ((x.pid !== undefined && !(Number.isSafeInteger(x.pid) && (x.pid as number) > 0)) || (x.host !== undefined && !s(x.host, 1024))) throw new Error("not a reservation of Stet");
  if (x.args_sha256 !== undefined && !(typeof x.args_sha256 === "string" && /^[0-9a-f]{64}$/.test(x.args_sha256))) throw new Error("not a reservation of Stet");
  if (x.approved !== undefined && x.approved !== true) throw new Error("not a reservation of Stet");
  if (x.sum_keys !== undefined && !sumKeysOk(x.sum_keys)) throw new Error("not a reservation of Stet");
  return x as unknown as Reservation;
}

/**
 * Where a pid means something: this start of this computer and, on Linux, this pid namespace (two containers can have one
 * host name and one folder). Undefined when /proc does not say it: then nobody can tell that a process is gone.
 */
export function computerId(platform: string = process.platform, read = (p: string): string => readFileSync(p, "utf8"), link = (p: string): string => readlinkSync(p)): string | undefined {
  if (platform !== "linux") return hostname();
  try {
    const boot = read("/proc/sys/kernel/random/boot_id").trim();
    const ns = link("/proc/self/ns/pid");
    return boot && ns ? `${hostname()} ${boot} ${ns}` : undefined;
  } catch {
    return undefined;
  }
}

/** The process that would write this call's receipt is known to be gone: a gateway of this computer that ended. */
function gone(r: Reservation): boolean {
  if (r.pid === undefined || r.host === undefined || r.host !== computerId()) return false;
  if (r.pid === process.pid) return Date.parse(r.started_at) < Date.now() - process.uptime() * 1000 - 1000; // an earlier process
  try {
    process.kill(r.pid, 0);
    return false;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "ESRCH";
  }
}

/**
 * The reservations that count now: those of today, and those of yesterday whose call may still run (its receipt then
 * gets today's date): started less than 24 hours ago, and its process not known to be gone. `problem`: a file or the
 * folder cannot be read, so no sum that uses them can be trusted. Files with other names are not Stet's and are not read.
 * `ended` (since 0.28): for the question if a call went out already. Then also those whose process is gone, those with a
 * later date (the clock was ahead), and, however old, those that name a payment (once_by): they are in no sum, but nobody
 * knows how their call ended. `written`: when the file was written.
 * `odd` (with `ended`): a file of another day that cannot be read.
 */
export function openReservations(root: string, on = today(), now = Date.now(), ended = false): { open: { file: string; r: Reservation; written: number }[]; problem?: string; odd?: { why: string; written: number } } {
  const dir = spendDir(root);
  const open: { file: string; r: Reservation; written: number }[] = [];
  let names: string[];
  try {
    refuseLinks(root, dir);
    names = readdirSync(dir).filter((f) => NAME.test(f));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return { open };
    return { open, problem: `${dir} cannot be read (${(e as Error).message}). ${FOR_A_PERSON} look at who changed it, then remove it: Stet makes it again` };
  }
  const yesterday = addDays(on, -1);
  let odd: { why: string; written: number } | undefined;
  names = names.filter((f) => ended || f.startsWith(on) || f.startsWith(yesterday)).sort();
  if (names.length > MAX_FILES) return { open, problem: `${dir} has more than ${MAX_FILES} files of calls with no receipt. ${FOR_A_PERSON} look at who made them, then delete them. They count only until midnight UTC` };
  for (const f of names) {
    const file = join(dir, f);
    const old = !f.startsWith(on);
    const written = lstatSync(file, { throwIfNoEntry: false })?.mtimeMs ?? now;
    try {
      const r = read(root, file);
      const age = r ? now - Date.parse(r.started_at) : 0;
      if (r && (!old || (ended ? age < DAY_MS || namesPayment(r) : age >= 0 && age < DAY_MS && !gone(r)))) open.push({ file, r, written });
    } catch (e) {
      if (old) odd = { written: Math.max(written, odd?.written ?? 0), why: `${file} cannot be read as a reserved amount (${(e as Error).message}). ${FOR_A_PERSON} look at who wrote it, then delete it` };
      else return { open, problem: `${file} cannot be read as a reserved amount (${(e as Error).message}). ${FOR_A_PERSON} look at who wrote it, then delete it. It counts only until midnight UTC` };
    }
  }
  return { open, ...(ended && odd !== undefined ? { odd } : {}) };
}

/** Why the open calls matter for a denial, and what a person can do. */
export function openNote(open: { file: string }[], sum: string, currency: string | undefined): string {
  const shown = open.slice(0, 3).map((x) => x.file).join(", ");
  return `The sum has ${sum} ${currency} of ${open.length} call${open.length === 1 ? "" : "s"} with no receipt yet (or whose process ended just after its receipt was written: then the amount is in the sum twice): ${shown}${open.length > 3 ? `, and ${open.length - 3} more in the same folder` : ""}. A call that still runs removes its file itself. ${FOR_A_PERSON} if the process is gone, and the call did not happen or its receipt is in the log (the same started_at), delete the file; else it counts until midnight UTC, or up to 24 hours after its start when nobody can tell whether it still runs`;
}

/** Write the reservation (a new file, then a rename: a crash never leaves half a file under a counted name). */
export function writeReservation(root: string, r: Reservation, on = today()): string {
  const dir = spendDir(root);
  // A folder from before 0.24 does not have the line: these files are of this machine and of today.
  if (!lstatSync(dir, { throwIfNoEntry: false })) ignoreLines(root, ["spend/"]);
  makeDir(root, dir);
  removeOld(root, on);
  const uuid = randomUUID();
  const tmp = join(dir, `.tmp-${uuid}`);
  try {
    withFile(root, tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, (fd) => {
      writeAll(fd, JSON.stringify(r) + "\n");
      fsyncSync(fd);
    });
    refuseLinks(root, dir);
    renameSync(tmp, fileOf(root, `${on}.${uuid}`));
  } catch (e) {
    try {
      unlinkSync(tmp);
    } catch {}
    throw e;
  }
  return `${on}.${uuid}`;
}

/** One reservation by its id. Undefined: there is none (its call was recorded already, or the id is wrong). */
export function reservationOf(root: string, id: string): Reservation | undefined {
  if (!RESERVATION_ID.test(id)) throw new Error("a reservation id looks like 2027-01-31.<uuid>");
  return read(root, fileOf(root, id));
}

/** The call has its receipt, or it did not run. */
export function releaseReservation(root: string, id: string): void {
  if (!RESERVATION_ID.test(id)) throw new Error("a reservation id looks like 2027-01-31.<uuid>");
  refuseLinks(root, spendDir(root));
  try {
    unlinkSync(fileOf(root, id));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
  }
}

/** Since 0.28: the call has a key for once_by. Its file stays until a person deletes it: the payment may have been made. */
const namesPayment = (r: Reservation): boolean => Object.keys(r.sum_keys ?? {}).some((k) => k.startsWith("["));

/** Files of days that no longer count: older than yesterday. Those of a later day stay (the clock may be wrong now). */
function removeOld(root: string, on: string): void {
  const dir = spendDir(root);
  const yesterday = addDays(on, -1);
  for (const f of readdirSync(dir)) {
    const day = NAME.exec(f)?.[1];
    const left = f.startsWith(".tmp-") && Date.now() - (lstatSync(join(dir, f), { throwIfNoEntry: false })?.mtimeMs ?? Date.now()) > DAY_MS;
    if ((day !== undefined && day < yesterday) || left) {
      try {
        const r = left ? undefined : read(root, join(dir, f));
        if (r && namesPayment(r)) continue;
      } catch {
        continue; // it can be the file of such a payment: a person looks and deletes it
      }
      try {
        unlinkSync(join(dir, f));
      } catch {} // it does not count any more: a file that cannot be removed is no reason to deny
    }
  }
}
