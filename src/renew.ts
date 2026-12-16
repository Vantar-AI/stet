// Work queue for the calling agent. Stet does not judge facts itself: the agent checks the source and runs `stet attest`.
import { daysBetween, today } from "./spec";
import { factValidity } from "./validity";
import type { FactFile } from "./scan";
import { conflictedPaths } from "./check";

export interface RenewTask {
  file: string;
  why: "source_changed" | "no_cert" | "changed" | "expired" | "expiring" | "no_source" | "no_expiry" | "unconfirmed" | "needs_sign" | "bad_signer" | "policy_changed" | "risk_policy" | "no_hash" | "conflict";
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
  const conflicted = conflictedPaths(files, on);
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
    const v = factValidity(f, on);
    let why: RenewTask["why"] | undefined;
    if (!v.valid) why = v.reason === "superseded" ? undefined : v.reason;
    else if (conflicted.has(f.path)) why = "conflict";
    else if (c.expires && daysBetween(on, c.expires) <= soon) why = "expiring";
    if (!why) continue;
    const next =
      why === "bad_signer" || why === "conflict"
        ? nextStep(f, why)
        : why === "needs_sign" && c.status === "pending_sign"
        ? `An agent already checked this. Ask ${c.owner ?? "the owner"} to confirm, then they run: stet sign ${f.path} --by person:<email>`
        : attest(c.source);
    tasks.push({ file: f.path, why, risk: c.risk, source: c.source, owner: c.owner, excerpt, next });
  }
  const rank: Record<RenewTask["why"], number> = { source_changed: 0, changed: 0, expired: 0, policy_changed: 0, needs_sign: 1, bad_signer: 1, risk_policy: 1, no_hash: 1, conflict: 1, unconfirmed: 2, no_source: 3, no_expiry: 4, expiring: 5, no_cert: 6 };
  tasks.sort((a, b) => (a.risk === b.risk ? 0 : a.risk === "high" ? -1 : 1) || rank[a.why] - rank[b.why] || a.file.localeCompare(b.file));
  return opts.max ? tasks.slice(0, opts.max) : tasks;
}

/** The exact next step for a fact that is not valid, written for an agent. */
export function nextStep(f: FactFile, reason: string): string {
  const c = f.cert;
  const attest = `stet attest ${f.path} --by agent:<you> --result confirmed|changed|refuted --evidence "<what you checked>"${c?.source ? "" : " --source <url-or-path>"}`;
  switch (reason) {
    case "needs_sign":
      return c?.status === "pending_sign"
        ? `An agent already checked this. Ask ${c.owner ?? "the owner"} to confirm, then they run: stet sign ${f.path} --by person:<email>`
        : `Check it against ${c?.source ?? "its source"}, then run: ${attest} (a person must sign it after)`;
    case "policy_changed":
      return "A person reviews .stet/people.yml and risk.high_paths in .stet/config.yml, then runs: stet pin";
    case "no_hash":
      return `A high-risk fact needs the hash of the checked text. A person re-checks it, then runs: stet sign ${f.path} --by person:<email>`;
    case "risk_policy":
      return `This path is high risk (risk.high_paths): a person signs it: stet sign ${f.path} --by person:<email>`;
    case "bad_signer":
      return `The signature does not match the key listed for ${c?.checked_by ?? "the signer"} in .stet/people.yml. That person runs: stet sign ${f.path} --by ${c?.checked_by ?? "person:<email>"} --key <their private.pem>`;
    case "conflict":
      return `Another valid fact with subject "${c?.subject}" has a different value. Find out which is true, then set stet.superseded_by on the other one or attest it as refuted.`;
    case "superseded":
      return `Read ${c?.superseded_by} instead.`;
    case "changed":
      return `The text changed after it was checked. Compare it with ${c?.source ?? "its source"}, then run: ${attest}`;
    default:
      return `Open ${c?.source ?? "the source"} and compare it with ${f.path}. Fix the text if it changed. Then run: ${attest}`;
  }
}

/** A renew task for a fact whose source changed since it was checked (from `stet sources`). */
export function sourceTask(f: FactFile, r: { status: string; detail?: string }): RenewTask {
  const c = f.cert!;
  return {
    file: f.path,
    why: "source_changed",
    risk: c.risk,
    source: c.source,
    owner: c.owner,
    excerpt: f.body.trim().slice(0, 300),
    next: `The source changed (${r.detail ?? r.status}). Open ${c.source}, compare it with ${f.path}, fix the text if needed, then run: stet attest ${f.path} --by agent:<you> --result confirmed|changed|refuted --evidence "<what you saw>" --quote "<short text from the source>"`,
  };
}
