// Selective disclosure for agent certificates (AGENT-CERT.md, "Hidden fields"), in the style of
// SD-JWT (IETF): the issuer signs salted hashes of some fields instead of the fields. The agent keeps
// the salts and values (disclosures) and reveals only what a site needs. Accountability fields
// (serial, level, operator name and domain, keys, mandate hash, dates, issuer) can never be hidden.
import { createHash, randomBytes } from "node:crypto";
import type { AgentCert, MandateLimit } from "./agentcert";
import { canonical } from "./keys";

/** Paths that may be hidden. `mandate.summary.limits.<action>` hides one limit. */
export const HIDEABLE = [
  "agent.purpose",
  "agent.runtime",
  "operator.responsible_person",
  "operator.contact",
  "operator.registration_id",
  "mandate.summary.actions",
  "mandate.summary.counterparties",
  "mandate.summary.human_approval_over",
] as const;
const LIMIT_PATH = /^mandate\.summary\.limits\.([a-z][a-z0-9_]{0,63})$/;

export const hideable = (path: string) => (HIDEABLE as readonly string[]).includes(path) || LIMIT_PATH.test(path);

const b64u = (s: string) => Buffer.from(s, "utf8").toString("base64url");
const unb64u = (s: string) => Buffer.from(s, "base64url").toString("utf8");
export const disclosureDigest = (disclosure: string) => createHash("sha256").update(Buffer.from(disclosure, "utf8")).digest("hex");
const B64U = /^[A-Za-z0-9_-]+$/;

export interface Presentation {
  v: 1;
  type: "stet-agent-presentation";
  certificate: AgentCert;
  disclosures: string[]; // base64url of JSON [salt, path, value]
}

type Obj = Record<string, unknown>;

/** The fields of a certificate or request that could be hidden and are not. */
export function shownFields(body: object): string[] {
  const limits = get(body as Obj, ["mandate", "summary", "limits"]);
  return [
    ...HIDEABLE.filter((p) => get(body as Obj, p.split(".")) !== undefined),
    ...(Array.isArray(limits) ? limits.map((l: MandateLimit | null) => `mandate.summary.limits.${l?.action}`).filter(hideable) : []),
  ].sort();
}

/**
 * The fields that `next` shows and that nobody could read before, when a certificate that it replaces hides something.
 * `chain`: all certificates before it, the newest first, because one in the middle may not have the field at all. The
 * names of hidden fields are not in a certificate, only their number: a field that is new since then is in the list too.
 * `changed`: a limit that was shown, now with another value: that may be the value of a second, hidden limit for the
 * action (a certificate from before 0.24 can have two).
 */
export function newlyShown(chain: object[], next: object): { fields: string[]; changed: string[] } {
  const hides = (c: object) => !!(c as { _sd?: unknown[] })._sd?.length;
  const out = { fields: [] as string[], changed: [] as string[] };
  if (!chain.some(hides)) return out;
  for (const p of new Set(shownFields(next))) {
    for (const c of chain) {
      if (shownFields(c).includes(p)) {
        if (LIMIT_PATH.test(p) && limitsOf(next, p).some((l) => !limitsOf(c, p).includes(l))) out.changed.push(p);
        break;
      }
      if (hides(c)) {
        out.fields.push(p);
        break;
      }
    }
  }
  return out;
}
/** The limits for the action in `path`, each as text. */
const limitsOf = (body: object, path: string): string[] => (get(body as Obj, ["mandate", "summary", "limits"]) as MandateLimit[]).filter((l) => l?.action === LIMIT_PATH.exec(path)![1]).map((l) => canonical(l));
const get = (o: Obj, path: string[]): unknown => path.reduce<unknown>((x, k) => (x && typeof x === "object" ? (x as Obj)[k] : undefined), o);

const disclosureOf = (path: string, value: unknown): string => b64u(JSON.stringify([randomBytes(16).toString("base64url"), path, value]));

/**
 * Take the fields at `paths` out of an unsigned certificate body and return the body with `_sd`
 * (sorted digests) and the disclosures the agent keeps. Call before signing.
 */
export function hideFields<T extends Obj>(body: T, paths: string[]): { body: T & { _sd: string[]; sd_alg: "sha-256" }; disclosures: string[] } {
  const out = structuredClone(body) as Obj;
  const disclosures: string[] = [];
  for (const path of [...new Set(paths)]) {
    if (!hideable(path)) throw new Error(`${path} cannot be hidden (allowed: ${HIDEABLE.join(", ")}, mandate.summary.limits.<action>)`);
    const lim = LIMIT_PATH.exec(path);
    let value: unknown;
    if (lim) {
      const sum = get(out, ["mandate", "summary"]) as { limits?: MandateLimit[] } | undefined;
      const mine = sum?.limits?.filter((l) => l.action === lim[1]) ?? [];
      if (!mine.length) throw new Error(`${path}: the mandate has no limit for ${lim[1]}`);
      sum!.limits = sum!.limits!.filter((l) => l.action !== lim[1]);
      if (!sum!.limits.length) delete sum!.limits;
      // Since 0.28 an action can have a limit per currency: all of them are hidden, each with its own disclosure.
      for (const l of mine.slice(0, -1)) disclosures.push(disclosureOf(path, l));
      value = mine.at(-1);
    } else {
      const keys = path.split(".");
      const parent = get(out, keys.slice(0, -1)) as Obj | undefined;
      value = parent?.[keys.at(-1)!];
      if (value === undefined) throw new Error(`${path}: the certificate has no such field`);
      delete parent![keys.at(-1)!];
    }
    disclosures.push(disclosureOf(path, value));
  }
  return { body: { ...(out as T), _sd: disclosures.map(disclosureDigest).sort(), sd_alg: "sha-256" }, disclosures };
}

/** A presentation that reveals only the chosen paths. */
export function present(cert: AgentCert, disclosures: string[], reveal: string[]): Presentation {
  const want = new Set(reveal);
  const chosen = disclosures.filter((d) => {
    try {
      return want.has(JSON.parse(unb64u(d))[1]);
    } catch {
      return false;
    }
  });
  const missing = [...want].filter((p) => !chosen.some((d) => JSON.parse(unb64u(d))[1] === p));
  if (missing.length) throw new Error(`no disclosure for: ${missing.join(", ")}`);
  return { v: 1, type: "stet-agent-presentation", certificate: cert, disclosures: chosen };
}

export const isPresentation = (v: unknown): v is Presentation => !!v && typeof v === "object" && (v as Presentation).type === "stet-agent-presentation";

/**
 * The certificate inside a known wrapper, else the document itself (since 0.24, one rule for stet agent verify and
 * the kill switch). Known wrappers: a presentation, and a registry agent entry (`/v1/agents/<serial>.json`: no
 * `type`, and it names the `serial` and `agent` of the certificate it holds). Any other document with a `certificate`
 * member is returned as it is, so the format check refuses it (bad_format).
 */
export function unwrapCertificate(v: unknown, o: { entryFields?: boolean } = {}): AgentCert {
  if (isPresentation(v)) return v.certificate;
  const x = v as { type?: unknown; serial?: unknown; agent?: unknown; certificate?: AgentCert } | null;
  if (!x || typeof x !== "object" || Array.isArray(x) || !x.certificate || typeof x.certificate !== "object") return v as AgentCert;
  const c = x.certificate;
  // entryFields false: the caller compares the certificate with what it looked up itself (killswitch.ts `bound`).
  // A registry entry names its serial and agent, and they are the certificate's. (Both must be there: a bare
  // { certificate } is not a registry entry.)
  const fieldsOk = o.entryFields === false || (typeof x.serial === "string" && x.serial === c.serial && typeof x.agent === "string" && x.agent === c.agent?.id);
  const entry = x.type === undefined && fieldsOk;
  return entry ? c : (v as AgentCert);
}

const once = (path: string, value: unknown): string => (LIMIT_PATH.test(path) ? JSON.stringify([path, (value as MandateLimit | null)?.currency]) : path);

/**
 * Check disclosures against the certificate's `_sd` and return a view of the certificate with the
 * revealed fields put back. The signature is checked on the certificate as issued, not on this view.
 */
export function applyDisclosures(cert: AgentCert, disclosures: string[]): { view: AgentCert; revealed: string[]; hidden: number; problems: string[] } {
  const problems: string[] = [];
  const sd = (cert as unknown as { _sd?: string[] })._sd ?? [];
  const view = structuredClone(cert) as unknown as Obj;
  const revealed: string[] = [];
  const seen = new Set<string>();
  for (const d of disclosures) {
    if (typeof d !== "string" || !B64U.test(d)) {
      problems.push("a disclosure has characters outside base64url");
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(unb64u(d));
    } catch {
      problems.push("a disclosure is not base64url JSON");
      continue;
    }
    const [salt, path, value] = Array.isArray(parsed) ? parsed : [];
    if (typeof salt !== "string" || typeof path !== "string" || parsed === undefined || (parsed as unknown[]).length !== 3) {
      problems.push("a disclosure is not [salt, path, value]");
      continue;
    }
    if (!sd.includes(disclosureDigest(d))) problems.push(`${path}: not in the certificate's _sd (changed or from another certificate)`);
    else if (!hideable(path)) problems.push(`${path}: cannot be a hidden field`);
    // A limit is one for an action and a currency (since 0.28), so the same path can come once for each currency.
    else if (seen.has(once(path, value))) problems.push(`${path}: disclosed twice`);
    else {
      seen.add(once(path, value));
      const lim = LIMIT_PATH.exec(path);
      if (lim) {
        const l = value as MandateLimit;
        if (!l || l.action !== lim[1]) {
          problems.push(`${path}: the value is for another action`);
          continue;
        }
        const m = view.mandate as Obj;
        const sum = (m.summary ??= { actions: [] }) as { limits?: MandateLimit[] };
        if (sum.limits?.some((x) => x.action === l.action && x.currency === l.currency)) {
          problems.push(`${path}: the certificate already shows this limit`);
          continue;
        }
        (sum.limits ??= []).push(l);
      } else {
        const keys = path.split(".");
        let parent = view;
        for (const k of keys.slice(0, -1)) parent = (parent[k] ??= {}) as Obj;
        if (parent[keys.at(-1)!] !== undefined) {
          problems.push(`${path}: the certificate already shows this field`);
          continue;
        }
        parent[keys.at(-1)!] = value;
      }
      revealed.push(path);
    }
  }
  delete view._sd;
  delete view.sd_alg;
  return { view: view as unknown as AgentCert, revealed, hidden: sd.length - revealed.length, problems };
}
