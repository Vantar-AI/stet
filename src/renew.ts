// Work queue for the calling agent. Stet does not judge facts itself: the agent checks the source and runs `stet attest`.
import { daysBetween, today, validity } from "./spec";
import type { FactFile } from "./scan";

export interface RenewTask {
  file: string;
  why: "no_cert" | "expired" | "expiring" | "no_source" | "no_expiry" | "unconfirmed" | "needs_sign";
  risk: "low" | "high";
  source?: string;
  owner?: string;
  excerpt: string;
  next: string; // exact command(s)
}

export function renewQueue(files: FactFile[], opts: { on?: string; expiringDays?: number; max?: number; includeUncertified?: boolean } = {}): RenewTask[] {
  const on = opts.on ?? today();
  const soon = opts.expiringDays ?? 7;
  const tasks: RenewTask[] = [];
  for (const f of files) {
    const c = f.cert;
    if (c?.superseded_by) continue;
    const excerpt = f.body.trim().slice(0, 300);
    const attest = (src?: string) =>
      `Open ${src ?? "the source"} and compare it with ${f.path}. Fix the text if it changed. Then run: stet attest ${f.path} --by agent:<you> --result confirmed|changed|refuted --evidence "<what you checked>"${src ? "" : " --source <url-or-path>"}`;
    if (!c) {
      if (opts.includeUncertified !== false) tasks.push({ file: f.path, why: "no_cert", risk: "low", excerpt, next: attest() });
      continue;
    }
    const v = validity(c, on);
    let why: RenewTask["why"] | undefined;
    if (!v.valid) why = v.reason === "superseded" ? undefined : v.reason;
    else if (c.expires && daysBetween(on, c.expires) <= soon) why = "expiring";
    if (!why) continue;
    const next =
      why === "needs_sign" && c.status === "pending_sign"
        ? `An agent already checked this. Ask ${c.owner ?? "the owner"} to confirm, then they run: stet sign ${f.path} --by person:<email>`
        : attest(c.source);
    tasks.push({ file: f.path, why, risk: c.risk, source: c.source, owner: c.owner, excerpt, next });
  }
  const rank: Record<RenewTask["why"], number> = { expired: 0, needs_sign: 1, unconfirmed: 2, no_source: 3, no_expiry: 4, expiring: 5, no_cert: 6 };
  tasks.sort((a, b) => (a.risk === b.risk ? 0 : a.risk === "high" ? -1 : 1) || rank[a.why] - rank[b.why] || a.file.localeCompare(b.file));
  return opts.max ? tasks.slice(0, opts.max) : tasks;
}
