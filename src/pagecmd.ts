// `stet page` (PAGES.md): what a company sends to a page server, and what a reader opens from a private link.
// Nothing leaves this computer before the person saw it: preview() lists what becomes public and what the server gets.
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { answersProblems, type AnswersDoc } from "./answersdoc";
import { certShapeProblems, type AgentCert } from "./agentcert";
import { stetDir } from "./config";
import { applyDisclosures, isPresentation, unwrapCertificate } from "./disclose";
import { resolveEvidence, type CertEvidence } from "./evidence";
import { keyFingerprint, publicPemOf } from "./keys";
import { readUrl } from "./net";
import * as P from "./page";
import { folderPrivateKey } from "./receipts";
import { chosenRegistry, PATHS, readRegistryFile } from "./registry";
import { writeSecret } from "./safefs";
import { parseSigned, parseStrictJson } from "./strict-json";
import { trustRoots } from "./trust";
import { wbaDirectoryUrl } from "./wba";

/** The page server of Stet. --to and STET_PAGE_SITE name another one: any server that follows PAGES.md works. */
export const DEFAULT_SITE = "https://trust.vantar.xyz";

export interface Kept {
  cert: AgentCert;
  disclosures: string[]; // of a presentation, or the file in the folder
  answers: AnswersDoc[];
}

const read = (f: string): unknown => {
  try {
    return parseStrictJson(readFileSync(f, "utf8"));
  } catch (e) {
    throw new Error(`${f}: ${(e as Error).message}`);
  }
};

/** The certificate of this folder (issued before self-declared), and the signed answers that the person names. */
export function kept(root: string, o: { cert?: string; answers?: string[]; disclosures?: string }): Kept {
  const agentDir = join(stetDir(root), "agent");
  const file = o.cert ? resolve(o.cert) : ["certificate.json", "self-declared.json"].map((f) => join(agentDir, f)).find((f) => existsSync(f));
  if (!file) throw new Error("no certificate in this folder: stet agent self-declare, or --cert <file>");
  const doc = read(file);
  const cert = unwrapCertificate(doc);
  const p = certShapeProblems(cert);
  if (p.length) throw new Error(`${file} is not a certificate: ${p[0]}`);
  const dFile = o.disclosures ? resolve(o.disclosures) : join(agentDir, "disclosures.json");
  const disclosures = isPresentation(doc) ? doc.disclosures : existsSync(dFile) ? (read(dFile) as string[]) : [];
  const answers = (o.answers ?? []).map((f) => {
    const a = read(f);
    const bad = answersProblems(a);
    if (bad.length) throw new Error(`${f} is not a file of signed answers: ${bad[0]}`);
    return a as AnswersDoc;
  });
  return { cert, disclosures, answers };
}

/** The entry for /.well-known/stet-agent.json that lets this folder's key speak for the agent on a page server. */
export const domainEntry = (cert: AgentCert): P.NamedAgent => ({ id: cert.agent.id, ...(cert.level === "self_declared" ? {} : { serial: cert.serial }), key_sha256: keyFingerprint(cert.agent.receipt_key) });

export async function registryDocs(registry?: string): Promise<P.RegistryDocs | undefined> {
  const at = chosenRegistry(registry);
  const [issuer, revoked, log] = await Promise.all([PATHS.issuer, PATHS.revoked, PATHS.log].map((p) => readRegistryFile(at, p)));
  if (issuer === undefined || revoked === undefined || log === undefined) return undefined;
  return { issuer: parseSigned(issuer) as P.RegistryDocs["issuer"], revoked: parseSigned(revoked) as P.RegistryDocs["revoked"], log: log.split("\n").filter(Boolean) };
}

/** What a page server reads for this certificate, read from here. `domain`: undefined when nobody read the file on it. */
export async function context(p: P.Published, o: { registry?: string; domain?: P.PageContext["domain"] }): Promise<P.PageContext> {
  const roots = trustRoots();
  const self = p.certificate.level === "self_declared";
  const c: P.PageContext = {
    now: new Date().toISOString(),
    roots: roots.roots,
    ...(roots.source === "override" ? { test: true } : {}),
    ...(self ? {} : { registry: await registryDocs(o.registry).catch(() => undefined) }),
    ...(o.domain ? { domain: o.domain } : {}),
  };
  const need = P.outsideNeeds(p, c);
  if (!need.statements.length && !need.keys.length && !need.wba) return c;
  // The same reading as `stet agent verify`: public addresses only. The other signers count like testers here.
  const orgs = p.answers.filter((a) => a.signer.startsWith("org:")).map((a) => ({ kind: "other", issuer: a.signer, sha256: "", expires: "" }) as unknown as CertEvidence);
  const got = await resolveEvidence([...(p.certificate.evidence ?? []), ...orgs], p.certificate.operator.domain, {});
  // A file that is there and is no key file stays in: agentPage says then that the statement does not hold.
  const keys = { ...Object.fromEntries([...got.keysInvalid.keys()].map((d) => [d, null])), ...Object.fromEntries(got.keys) };
  const wba: Record<string, unknown> = {};
  if (need.wba) {
    try {
      wba[need.wba] = parseSigned(new TextDecoder().decode((await readUrl(wbaDirectoryUrl(need.wba), { publicOnly: true, max: 256 << 10, headers: { accept: "application/json" } })).body));
    } catch {}
  }
  return { ...c, statements: Object.fromEntries(got.statements), keys, wba };
}

// ---------- before something is sent ----------

const NO_TEXT = /^(?:sig|key|receipt_key|gateway_key|_sd|sd_alg|v|type|proof)$|sha256$/;
/** Every text in a document with its place, without keys, hashes and signatures. */
function leaves(v: unknown, at = ""): [string, string][] {
  if (v === null || v === undefined) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, `${at}[${i + 1}]`));
  if (typeof v === "object") return Object.entries(v).flatMap(([k, x]) => (NO_TEXT.test(k) ? [] : leaves(x, at ? `${at}.${k}` : k)));
  return [[at, String(v)]];
}
const bare = (s: string) => s.replace(/^(?:person:|declared: |org:)/, "");

export interface Preview {
  public: P.AgentPage; // exactly what the page shows
  everybody: [string, string][];
  server_only: [string, string][]; // the server gets it and does not show it
  hidden_fields: number; // closed in the certificate: nobody gets these
  in_registry: boolean;
}

/** agentPage makes the page and this list, so the list cannot be another one than the page. */
export function preview(p: P.Published, c: P.PageContext): Preview {
  const page = P.agentPage(p, { ...c, domain: { agents: [domainEntry(p.certificate)], read: c.now } });
  const d = page.details;
  const shown = new Set(leaves(page).map(([, v]) => bare(v)));
  const everybody: [string, string][] = [
    ["agent", page.agent],
    ["state", page.state_label],
    ["level", page.label],
    ["valid", `${page.not_before} to ${page.expires}`],
    ["serial", page.serial],
  ];
  if (d) {
    everybody.push(["company", `${d.company.name}${d.company.by === "company" ? " (the page says that nobody checked the name)" : ""}`]);
    for (const [k, v] of [["jurisdiction", d.company.jurisdiction], ["registration", d.company.registration_id], ["name of the agent", d.name], ["purpose", d.purpose], ["contact", d.contact], ["model", d.model], ["host", d.host], ["may do", d.actions.join(", ")], ["a person approves over", d.approval_over], ["responsible person", d.people?.responsible], ["signed the mandate", d.people?.mandate_signed_by], ["approves", d.people?.approvers.join(", ")]] as const) if (v) everybody.push([k, v]);
    for (const l of d.limits ?? []) everybody.push([`limit for ${l.action}`, [l.per_action && `${l.per_action} ${l.currency} each`, l.per_day && `${l.per_day} ${l.currency} per day`].filter(Boolean).join(", ")]);
    for (const a of d.answers) everybody.push([`${a.no}. ${a.question}`, `${a.answer.toUpperCase().replaceAll("_", " ")}${a.findings.map((f) => `; ${f.why}${f.source ? ` (${P.sourceText(f.source)})` : ""}`).join("")}`]);
    if (d.files) everybody.push(["files", "the certificate and the signed answers, with everything in them"]);
  }
  const rest = [...leaves(p.certificate, "certificate"), ...leaves(p.answers, "answers"), ...leaves(p.disclosures?.length ? applyDisclosures(p.certificate, p.disclosures).view : undefined, "opened")];
  const seen = new Set<string>();
  const server_only = d?.files ? [] : rest.filter(([, v]) => !shown.has(bare(v)) && !seen.has(bare(v)) && seen.add(bare(v)));
  return { public: page, everybody, server_only, hidden_fields: d?.hidden_fields ?? 0, in_registry: p.certificate.level !== "self_declared" };
}

// ---------- the server ----------

export class PageError extends Error {
  constructor(
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

/** One signed request. Never follows a redirect: the answer of another server means nothing. */
export async function send(root: string, r: { site: string; agent: string; do: P.PageAction; body: P.PageRequest["body"] }): Promise<Record<string, unknown>> {
  const doc = P.signPageRequest(folderPrivateKey(root), r);
  const res = await fetch(`${r.site}/api/v1/requests`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(doc), redirect: "error", signal: AbortSignal.timeout(60_000) }).catch((e: Error) => {
    throw new PageError("not_reached", `cannot reach ${r.site} (${e.name === "TimeoutError" ? "timeout" : ((e as { code?: string }).code ?? "no connection")})`);
  });
  const text = await res.text();
  let a: { ok?: boolean; code?: unknown; error?: unknown } & Record<string, unknown>;
  try {
    a = JSON.parse(text.slice(0, 1 << 20)) as typeof a;
  } catch {
    throw new PageError("not_a_page_server", `${r.site} answered ${res.status} and no JSON: is this the address of a page server?`);
  }
  if (a?.ok !== true) throw new PageError(typeof a?.code === "string" ? a.code : "error", typeof a?.error === "string" ? a.error : `the server answered ${res.status}`);
  const { ok: _ok, ...rest } = a;
  return rest;
}
export const holdsKey = (root: string, cert: AgentCert): boolean => keyFingerprint(publicPemOf(folderPrivateKey(root))) === keyFingerprint(cert.agent.receipt_key);

// ---------- private links ----------

export interface LinkNote {
  id: string;
  for: string;
  until: string;
  made: string;
  site: string;
  agent: string;
}
const notes = (root: string) => join(stetDir(root), "agent", "links.json");
/** Who got which link. Only on this computer: the server does not know the receivers. The secret of a link is not in it. */
export function linkNotes(root: string): LinkNote[] {
  const f = notes(root);
  if (!existsSync(f)) return [];
  const v = read(f);
  return Array.isArray(v) ? (v as LinkNote[]) : [];
}
export const saveLinkNote = (root: string, n: LinkNote): void => writeSecret(root, notes(root), JSON.stringify([...linkNotes(root), n], null, 2) + "\n");

export async function makeLink(root: string, k: Kept, o: { site: string; for: string; until: string; reveal: string[] }): Promise<{ link: string; id: string }> {
  const id = P.newId();
  const open = o.reveal.length ? k.disclosures.filter((d) => o.reveal.includes(pathOf(d))) : [];
  const shared: P.Shared = { v: 1, type: "stet-page-share", for: o.for, agent: k.cert.agent.id, until: o.until, made: new Date().toISOString(), certificate: k.cert, disclosures: open, answers: k.answers };
  const { sealed, key, proof_sha256 } = await P.sealShare(shared, { site: o.site, id });
  await send(root, { site: o.site, agent: k.cert.agent.id, do: "share", body: { id, until: o.until, sealed, proof_sha256 } });
  saveLinkNote(root, { id, for: o.for, until: o.until, made: shared.made.slice(0, 10), site: o.site, agent: shared.agent });
  return { link: `${o.site}/s/${id}#${key}`, id };
}
export const pathOf = (disclosure: string): string => {
  try {
    return String((JSON.parse(Buffer.from(disclosure, "base64url").toString("utf8")) as unknown[])[1]);
  } catch {
    return "";
  }
};

/** Opens a private link here, without the script of the server, and checks what is in it. */
export async function openLink(link: string, o: { registry?: string }): Promise<{ page: P.AgentPage; shared: P.Shared; domain_problem?: string }> {
  const { site, id, key } = P.parseShareLink(link);
  const local = site.startsWith("http://"); // parseShareLink allows this only for the own computer
  const json = async (url: string, publicOnly: boolean, max: number, more: Record<string, string> = {}) => parseSigned(new TextDecoder().decode((await readUrl(url, { publicOnly, max, headers: { accept: "application/json", ...more } })).body)) as Record<string, unknown>;
  let got: Record<string, unknown>;
  try {
    got = await json(`${site}/api/v1/shared/${id}`, !local, 32 << 20, { "x-stet-open": await P.shareProof(key, id) });
  } catch (e) {
    if ((e as { status?: number }).status === 404) throw new PageError("not_found", "There is nothing behind this link: it ended, the company took it back, it never existed, or the part after the # is not the right one.");
    if ((e as { status?: number }).status === 403) throw new PageError("hidden", `The server hides this page now, for example after a report. Ask the company, or the server: ${site}/report has the address.`);
    throw e;
  }
  const shared = await P.openShare(String(got.sealed), key, { site, id, agent: String(got.agent), until: String(got.until) });
  const domain = shared.certificate.operator.domain;
  let named: P.PageContext["domain"];
  let domain_problem: string | undefined;
  try {
    named = { agents: P.agentsOfDomain(await json(`https://${domain}/.well-known/stet-agent.json`, true, 1 << 20), domain), read: new Date().toISOString() };
  } catch (e) {
    domain_problem = (e as Error).message;
  }
  const c = await context({ certificate: shared.certificate, answers: shared.answers, show: [...P.SHOW], disclosures: shared.disclosures }, { registry: o.registry, domain: named });
  return { page: P.sharedPage(shared, c), shared, ...(domain_problem ? { domain_problem } : {}) };
}
