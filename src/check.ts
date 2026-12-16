import { daysBetween, today } from "./spec";
import { factValidity } from "./validity";
import type { FactFile } from "./scan";

export type Level = "error" | "warn" | "info";

export type Code =
  | "NO_CERT"
  | "BAD_CERT"
  | "BAD_FRONTMATTER"
  | "EXPIRED"
  | "EXPIRING"
  | "NO_EXPIRY"
  | "NO_SOURCE"
  | "UNCONFIRMED"
  | "NEEDS_SIGN"
  | "CONFLICT"
  | "SUPERSEDED_TARGET_MISSING"
  | "STALE_MARKER"
  | "CHANGED"
  | "BAD_SIGNER"
  | "RISK_POLICY"
  | "POLICY_CHANGED"
  | "NO_HASH"
  | "UNKEYED_SIGN"
  | "NO_FACTS"
  | "NONE_VALID";

export interface Finding {
  code: Code;
  level: Level;
  file: string;
  message: string;
  fix: string; // exact next step, written for an agent
}

export interface CheckOptions {
  on?: string;
  expiringDays?: number;
  strict?: boolean; // NO_CERT becomes an error
  /** Whether the folder has .stet/people.yml. false: person signatures are unkeyed claims (UNKEYED_SIGN). undefined: not checked. */
  people?: boolean;
}

// Words that say "this content is no longer current" while the certificate may still say valid.
const STALE_RE = /\b(SUPERSEDED|OUTDATED|DEPRECATED|OBSOLETE|NO LONGER (?:TRUE|VALID|CURRENT))\b/;

export function check(files: FactFile[], opts: CheckOptions = {}): Finding[] {
  const on = opts.on ?? today();
  const expiringDays = opts.expiringDays ?? 7;
  const findings: Finding[] = [];
  const paths = new Set(files.map((f) => f.path));
  const add = (f: Finding) => findings.push(f);
  let validCount = 0;

  for (const f of files) {
    if (f.frontmatterError) {
      add({ code: "BAD_FRONTMATTER", level: "error", file: f.path, message: `frontmatter is not valid YAML: ${f.frontmatterError}`, fix: `Fix the YAML frontmatter in ${f.path}.` });
      continue;
    }
    if (f.certErrors.length) {
      add({ code: "BAD_CERT", level: "error", file: f.path, message: f.certErrors.join("; "), fix: `Fix the stet: block in ${f.path} (see SPEC.md).` });
      continue;
    }
    const c = f.cert;
    if (!c) {
      add({
        code: "NO_CERT",
        level: opts.strict ? "error" : "info",
        file: f.path,
        message: "no certificate: nobody has checked this fact",
        fix: `Read ${f.path}, find its source, then run: stet attest ${f.path} --by agent:<you> --result confirmed --source <url-or-path> --evidence "<what you checked>"`,
      });
      continue;
    }
    if (c.superseded_by) {
      if (!paths.has(c.superseded_by)) {
        add({ code: "SUPERSEDED_TARGET_MISSING", level: "error", file: f.path, message: `superseded_by points to missing file ${c.superseded_by}`, fix: `Set stet.superseded_by in ${f.path} to an existing file.` });
      }
      continue; // superseded facts are never served, nothing else to check
    }
    const attestCmd = `stet attest ${f.path} --by agent:<you> --result confirmed|changed|refuted --evidence "<what you checked>"`;
    if (c.status === "unconfirmed") {
      // Known to be wrong or not confirmed: never served. Signing it would be wrong, so only ask to correct it.
      add({ code: "UNCONFIRMED", level: "warn", file: f.path, message: `marked unconfirmed${c.note ? `: ${c.note}` : ""}`, fix: `Correct the fact or confirm it, then run: ${attestCmd}` });
      continue;
    }
    if (!c.source) add({ code: "NO_SOURCE", level: "error", file: f.path, message: "no source: the fact cannot be checked", fix: `Find the source of ${f.path}, then run: ${attestCmd} --source <url-or-path>` });
    if (!c.expires) add({ code: "NO_EXPIRY", level: "error", file: f.path, message: "no expiry date", fix: `Run: ${attestCmd}` });
    else if (c.expires < on) add({ code: "EXPIRED", level: "error", file: f.path, message: `expired on ${c.expires} (${daysBetween(c.expires, on)} days ago)`, fix: `Re-check against ${c.source ?? "its source"}, then run: ${attestCmd}` });
    else if (daysBetween(on, c.expires) <= expiringDays) add({ code: "EXPIRING", level: "warn", file: f.path, message: `expires on ${c.expires}`, fix: `Re-check soon: ${attestCmd}` });
    if (c.risk === "high" && !(c.status === "checked" && c.checked_by?.startsWith("person:"))) {
      add({ code: "NEEDS_SIGN", level: "error", file: f.path, message: `high-risk fact not signed by a person${c.owner ? ` (owner: ${c.owner})` : ""}`, fix: `Ask ${c.owner ?? "the owner"} to confirm, then they run: stet sign ${f.path} --by person:<email>` });
    }
    const v = factValidity(f, on);
    if (v.valid) validCount++;
    if (!v.valid && v.reason === "bad_signer") add({ code: "BAD_SIGNER", level: "error", file: f.path, message: `no valid signature by ${c.checked_by} with the key in .stet/people.yml`, fix: `${c.checked_by} runs: stet sign ${f.path} --by ${c.checked_by} --key <their private.pem>` });
    if (!v.valid && v.reason === "policy_changed") add({ code: "POLICY_CHANGED", level: "error", file: f.path, message: ".stet/people.yml or risk.high_paths changed since it was pinned: no fact is served", fix: "A person reviews the change, then runs: stet pin (or restores the old file)" });
    if (!v.valid && v.reason === "no_hash") add({ code: "NO_HASH", level: "error", file: f.path, message: "high-risk fact without content_sha256: the text it was checked with is unknown", fix: `A person re-checks it, then runs: stet sign ${f.path} --by person:<email>` });
    if (!v.valid && v.reason === "risk_policy") add({ code: "RISK_POLICY", level: "error", file: f.path, message: "this path is listed in risk.high_paths, but the certificate says risk: low", fix: `A person checks it, then runs: stet sign ${f.path} --by person:<email>` });
    if (opts.people === false && v.valid && c.risk === "high" && c.checked_by?.startsWith("person:"))
      add({ code: "UNKEYED_SIGN", level: "warn", file: f.path, message: `signed as ${c.checked_by} without a key: this folder has no .stet/people.yml, so anyone could have typed that name`, fix: `List who may sign: stet person add ${c.checked_by} --pub <their public.pem>, then they re-sign: stet sign ${f.path} --by ${c.checked_by} --key <their private.pem>` });
    if (!v.valid && v.reason === "changed") add({ code: "CHANGED", level: "error", file: f.path, message: "the text changed after it was checked", fix: `Re-check the new text against ${c.source ?? "its source"}, then run: ${attestCmd}` });
    if (v.valid && STALE_RE.test(f.body + "\n" + String(f.frontmatter.description ?? ""))) {
      add({ code: "STALE_MARKER", level: "warn", file: f.path, message: "text says SUPERSEDED/OUTDATED/DEPRECATED but the certificate is valid", fix: `Set stet.superseded_by or stet.status: unconfirmed in ${f.path}.` });
    }
  }

  // Conflicts: same subject, different value, both currently valid.
  for (const group of conflictGroups(files, on)) {
    const desc = group.map((f) => `${f.path}="${f.cert!.value}"`).join(", ");
    for (const f of group) {
      add({ code: "CONFLICT", level: "error", file: f.path, message: `subject "${f.cert!.subject}" has different values: ${desc}`, fix: `Decide which value is true. Set stet.superseded_by on the others, or mark them unconfirmed.` });
    }
  }

  // A folder where nothing can be trusted must not look like a clean pass (outside review 12.2026).
  if (files.length === 0) add({ code: "NO_FACTS", level: "warn", file: ".", message: "no Markdown facts found in this folder", fix: "Run stet in the folder that holds your facts, or pass --root <dir>." });
  else if (validCount === 0) add({ code: "NONE_VALID", level: "warn", file: ".", message: `0 of ${files.length} facts have a valid certificate: an agent gets nothing through the gate`, fix: "Run: stet renew (the work queue), or stet check --strict to fail on uncertified facts." });

  const order: Record<Level, number> = { error: 0, warn: 1, info: 2 };
  return findings.sort((a, b) => order[a.level] - order[b.level] || a.file.localeCompare(b.file));
}

/** Groups of currently valid facts that share a subject but disagree on the value. */
export function conflictGroups(files: FactFile[], on: string = today()): FactFile[][] {
  const bySubject = new Map<string, FactFile[]>();
  for (const f of files) {
    const c = f.cert;
    if (!c?.subject || c.value === undefined || !factValidity(f, on).valid) continue;
    const key = c.subject.toLowerCase();
    bySubject.set(key, [...(bySubject.get(key) ?? []), f]);
  }
  return [...bySubject.values()].filter((g) => new Set(g.map((f) => f.cert!.value!.trim().toLowerCase())).size > 1);
}

/** Paths of facts that are valid on their own but contradict another valid fact. */
export function conflictedPaths(files: FactFile[], on: string = today()): Set<string> {
  return new Set(conflictGroups(files, on).flat().map((f) => f.path));
}

export interface Stats {
  files: number;
  certified: number;
  valid: number;
  uncertified: number;
  by_code: Record<string, number>;
  uncertified_age_days: { median: number | null; over_30: number; over_90: number };
  stale_marked_but_served: number; // text says SUPERSEDED/OUTDATED/... yet no certificate keeps agents away
}

export function stats(files: FactFile[], findings: Finding[], on: string = today()): Stats {
  const by_code: Record<string, number> = {};
  for (const f of findings) by_code[f.code] = (by_code[f.code] ?? 0) + 1;
  const uncert = files.filter((f) => !f.cert);
  const ages = uncert.map((f) => daysBetween(f.mtime, on)).sort((a, b) => a - b);
  return {
    files: files.length,
    certified: files.filter((f) => f.cert).length,
    valid: files.filter((f) => factValidity(f, on).valid).length,
    uncertified: uncert.length,
    by_code,
    stale_marked_but_served: files.filter((f) => !f.cert?.superseded_by && f.cert?.status !== "unconfirmed" && STALE_RE.test(f.body + "\n" + String(f.frontmatter.description ?? ""))).length,
    uncertified_age_days: {
      median: ages.length ? ages[Math.floor(ages.length / 2)]! : null,
      over_30: ages.filter((a) => a > 30).length,
      over_90: ages.filter((a) => a > 90).length,
    },
  };
}
