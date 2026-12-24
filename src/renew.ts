// Work queue for the calling agent. Stet does not judge facts itself: the agent checks the source and runs `stet attest`.
import { daysBetween, today } from "./spec";
import { policyProblem } from "./anchor";
import { factValidity, rootOf } from "./validity";
import type { FactFile } from "./scan";
import { command, inQuotes, ours, quoted, RENAME_FIRST, said, say, shellArg, shellFile, show, type Shown } from "./show";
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
    if (c?.superseded_by || f.unreadable) continue; // unreadable: stet check reports it
    const excerpt = f.body.trim().slice(0, 300);
    const arg = shellFile(f.path);
    const attest = (src?: string) =>
      arg === undefined ? ours(RENAME_FIRST) : say`Open ${src ? quoted(src) : say`the source`} and compare it with ${quoted(f.path)}. Fix the text if it changed. Then run: ${command(`stet attest ${arg} --by agent:<you> --result confirmed|changed|refuted --evidence "<what you checked>"${src ? "" : " --source <url-or-path>"}`)}`;
    if (!c) {
      if (opts.includeUncertified !== false) tasks.push({ file: f.path, why: "no_cert", risk: "low", excerpt, ...said("next", attest()) });
      continue;
    }
    const v = factValidity(f, on);
    let why: RenewTask["why"] | undefined;
    if (!v.valid) why = v.reason === "superseded" ? undefined : v.reason;
    else if (conflicted.has(f.path)) why = "conflict";
    else if (c.expires && daysBetween(on, c.expires) <= soon) why = "expiring";
    if (!why) continue;
    const next =
      why === "bad_signer" || why === "conflict" || why === "policy_changed"
        ? nextStep(f, why)
        : why === "needs_sign" && c.status === "pending_sign" && arg !== undefined
        ? say`An agent already checked this. Ask ${c.owner ? quoted(c.owner) : say`the owner`} to confirm, then they run: ${command(`stet sign ${arg} --by person:<email> --key <their private.pem>`)}`
        : attest(c.source);
    tasks.push({ file: f.path, why, risk: c.risk, source: c.source, owner: c.owner, excerpt, ...said("next", next) });
  }
  const rank: Record<RenewTask["why"], number> = { source_changed: 0, changed: 0, expired: 0, policy_changed: 0, needs_sign: 1, bad_signer: 1, risk_policy: 1, no_hash: 1, conflict: 1, unconfirmed: 2, no_source: 3, no_expiry: 4, expiring: 5, no_cert: 6 };
  tasks.sort((a, b) => (a.risk === b.risk ? 0 : a.risk === "high" ? -1 : 1) || rank[a.why] - rank[b.why] || a.file.localeCompare(b.file));
  return opts.max ? tasks.slice(0, opts.max) : tasks;
}

/** The exact next step for a fact that is not valid, written for an agent. */
export function nextStep(f: FactFile, reason: string): Shown {
  const c = f.cert;
  const asked = (reason === "risk_policy" && f.asked) || f.path;
  const signer = c?.checked_by ?? "";
  const arg = shellFile(f.path, [asked, signer]);
  const attestArg = shellFile(asked, [f.path]);
  if ((arg === undefined || attestArg === undefined) && !["policy_changed", "conflict", "superseded"].includes(reason)) return ours(RENAME_FIRST);
  const attest = command(`stet attest ${attestArg} --by agent:<you> --result confirmed|changed|refuted --evidence "<what you checked>"${c?.source ? "" : " --source <url-or-path>"}`);
  switch (reason) {
    case "needs_sign":
      return c?.status === "pending_sign"
        ? say`An agent already checked this. Ask ${c.owner ? quoted(c.owner) : say`the owner`} to confirm, then they run: ${command(`stet sign ${arg} --by person:<email> --key <their private.pem>`)}`
        : say`Check it against ${c?.source ? quoted(c.source) : say`its source`}, then run: ${attest} (a person must sign it after)`;
    case "policy_changed":
      return policyProblem(rootOf(f)!) ?? say`run it again: the policy is fine now`;
    case "no_hash":
      return say`A high-risk fact needs the hash of the checked text. A person re-checks it, then runs: ${command(`stet sign ${arg} --by person:<email> --key <their private.pem>`)}`;
    case "risk_policy":
      return say`This path is high risk (risk.high_paths). Check it against ${c?.source ? quoted(c.source) : say`its source`}, then run: ${attest} Then a person signs it: ${command(`stet sign ${arg} --by person:<email> --key <their private.pem>`)}`;
    case "bad_signer":
      return say`The signature does not match the key listed for ${c?.checked_by ? quoted(c.checked_by) : say`the signer`} in .stet/people.yml. That person runs: ${command(`stet sign ${arg} --by ${(signer && shellArg(signer, [f.path])) || "person:<email>"} --key <their private.pem>`)}`;
    case "conflict":
      return say`Another valid fact with subject ${inQuotes(c?.subject)} has a different value. Find out which is true, then set stet.superseded_by on the other one or attest it as refuted.`;
    case "superseded":
      return say`Read ${quoted(c?.superseded_by)} instead.`;
    case "changed":
      return say`The text changed after it was checked. Compare it with ${c?.source ? quoted(c.source) : say`its source`}, then run: ${attest}`;
    default:
      return say`Open ${c?.source ? quoted(c.source) : say`the source`} and compare it with ${quoted(f.path)}. Fix the text if it changed. Then run: ${attest}`;
  }
}

/** A renew task for a fact whose source changed since it was checked (from `stet sources`). */
export function sourceTask(f: FactFile, r: { status: string; detail?: string }): RenewTask {
  const c = f.cert!;
  const arg = shellFile(f.path);
  return {
    file: f.path,
    why: "source_changed",
    risk: c.risk,
    source: c.source,
    owner: c.owner,
    excerpt: f.body.trim().slice(0, 300),
    ...said("next", arg === undefined ? ours(RENAME_FIRST) : say`The source changed (${show(r.detail ?? r.status, 300)}). Open ${quoted(c.source)}, compare it with ${quoted(f.path)}, fix the text if needed, then run: ${command(`stet attest ${arg} --by agent:<you> --result confirmed|changed|refuted --evidence "<what you saw>" --quote "<short text from the source>"`)}`),
  };
}
