import { pinWarning, policyProblem } from "./anchor";
import { parseSigned } from "./strict-json";
import { loadPeople } from "./people";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { existsSync } from "node:fs";
import { relative, resolve, sep } from "node:path";
import { z } from "zod";
import { attest, factText } from "./attest";
import { check, stats } from "./check";
import { loadConfig } from "./config";
import { factRef, readReceipts, writeReceipt } from "./receipts";
import { renewQueue } from "./renew";
import { askedPath, factPath, readFact, scan } from "./scan";
import { readInside } from "./safefs";
import { getFact, searchFacts } from "./serve";
import { chosenRegistry, normRegistry } from "./registry";
import { DEFAULT_REGISTRY } from "./trust";
import { fetchVerified } from "./publish";
import { json as exact, message, warn, say } from "./show";
import { agentFingerprint } from "./sources";
import { verifyTarget, applyStrict } from "./agentverify";

const INSTRUCTIONS = `Stet guards a folder of Markdown facts with certificates (source, who checked, when, expiry).
- Read facts ONLY through stet_search / stet_get. Default mode "verified" serves only valid facts; anything withheld is listed with the reason. Do not present a withheld fact as true.
- If a fact you need is withheld or expired: open its source, compare, fix the text if it changed, then call stet_attest with honest evidence. Never attest without checking the source.
- High-risk facts (prices, policies, legal, medical) need a person: after your attest they stay "pending_sign" until a person runs \`stet sign\`. Tell the user who must sign.
- \`stet pin\`, \`stet person add\`, \`stet receipts accept-head\` and \`stet agent forget-registry\` are for a person only: when a next step names one, tell the user why and ask them to run it.
- Use stet_renew_queue when asked to maintain the knowledge base.
- For another company's facts (prices, terms, hours), use stet_fetch with their domain instead of guessing or scraping.
- Before you act on another agent's offer or request, check it with stet_agent_verify. Act only if valid is true and the action fits mandate. A self-declared certificate is not checked by Stet.`;

const isJson = (t: string) => {
  try {
    return typeof JSON.parse(t) === "object";
  } catch {
    return false;
  }
};
/** A JSON document, or a receipt log: its first line is one. */
const jsonOrLines = (text: string) => isJson(text) || isJson(text.trimStart().split("\n", 1)[0]!);

const json = (data: unknown) => ({ content: [{ type: "text" as const, text: exact(data) }] });

export async function startMcp(rootIn: string) {
  const root = resolve(rootIn);
  const wrong = policyProblem(root) ?? pinWarning(root);
  if (wrong) warn(say`stet mcp: warning: ${wrong}`);
  const server = new McpServer({ name: "stet", version: "0.31.1" }, { instructions: INSTRUCTIONS });
  // An error is one line for the agent: a name of others in it (an offer, a certificate) cannot add lines of its own.
  const failed = (e: unknown) => ({ isError: true, content: [{ type: "text" as const, text: String(message((e as Error).message)) }] });
  const register = server.registerTool.bind(server) as (name: string, config: object, run: (...a: unknown[]) => unknown) => unknown;
  server.registerTool = ((name: string, config: object, run: (...a: unknown[]) => unknown) =>
    register(name, config, async (...a) => {
      try {
        return await run(...a);
      } catch (e) {
        return failed(e);
      }
    })) as typeof server.registerTool;
  // Receipts name the client that asked: STET_AGENT wins, else the MCP client's own name.
  const who = () => {
    if (process.env.STET_AGENT) return process.env.STET_AGENT;
    const name = server.server.getClientVersion()?.name;
    return name ? `agent:${name}` : "agent:mcp-client";
  };

  server.registerTool(
    "stet_search",
    {
      description: "Search the fact folder. verified mode (default) returns only facts with a valid certificate; withheld matches are listed with the reason. Writes a signed receipt.",
      inputSchema: { query: z.string(), mode: z.enum(["verified", "annotate"]).optional(), limit: z.number().int().min(1).max(50).optional() },
    },
    async ({ query, mode, limit }) => json(searchFacts(root, query, { mode, limit, agent: who() })),
  );

  server.registerTool(
    "stet_get",
    {
      description: "Read one fact file through the certificate gate. In verified mode an invalid fact is withheld with its reason. Writes a signed receipt.",
      inputSchema: { file: z.string().describe("path relative to the fact folder"), mode: z.enum(["verified", "annotate"]).optional() },
    },
    async ({ file, mode }) => json(getFact(root, file, { mode, agent: who() })),
  );

  server.registerTool(
    "stet_check",
    { description: "Audit the fact folder: expired, unsourced, unsigned high-risk, conflicting and stale-marked facts.", inputSchema: { include_uncertified: z.boolean().optional() } },
    async ({ include_uncertified }) => {
      const cfg = loadConfig(root);
      const files = scan(root);
      const findings = check(files, { expiringDays: cfg.expiring_days, people: loadPeople(root) !== null, unpinned: pinWarning(root) });
      return json({ stats: stats(files, findings), findings: include_uncertified ? findings : findings.filter((f) => f.level !== "info") });
    },
  );

  server.registerTool(
    "stet_renew_queue",
    { description: "Facts that need re-checking, most urgent first, each with the exact next step.", inputSchema: { max: z.number().int().min(1).max(200).optional() } },
    async ({ max }) => {
      const all = renewQueue(scan(root), { expiringDays: loadConfig(root).expiring_days });
      const tasks = all.slice(0, max ?? 20);
      return json({ total: all.length, remaining: all.length - tasks.length, tasks });
    },
  );

  server.registerTool(
    "stet_attest",
    {
      description: "Record that you checked a fact against its source. result: confirmed (still true), changed (you corrected the text first), refuted (no longer true). High-risk facts become pending_sign until a person signs.",
      inputSchema: {
        file: z.string(),
        result: z.enum(["confirmed", "changed", "refuted"]),
        evidence: z.string().min(5).describe("what you checked and what you found"),
        source: z.string().optional(),
        risk: z.enum(["low", "high"]).optional(),
        owner: z.string().optional(),
        quote: z.string().optional().describe("short text from the source that proves the fact; Stet checks it is there and re-checks it later. Only with a source that Stet can read from here: a fact file of this folder or a public web page"),
      },
    },
    async ({ file, result, evidence, source, risk, owner, quote }) => {
      const abs = factPath(root, file);
      if (!abs) return failed(new Error(`no such fact file: ${file} (only .md files inside the folder)`));
      try {
        const seen = factText(root, abs); // before the source is loaded
        const old = readFact(root, abs).cert;
        const { note, ...fp } = result === "refuted" ? { note: undefined } : await agentFingerprint(root, file, source ?? old?.source, quote, old);
        const cert = attest(root, abs, { by: who().startsWith("agent:") ? who() : `agent:${who()}`, result, evidence, source, risk, owner, asked: askedPath(root, file), seen, ...fp });
        writeReceipt(root, { kind: "attest", agent: who(), tool: "stet_attest", facts: [factRef(readFact(root, abs))] });
        return json({ ok: true, file, certificate: cert, ...(note ? { note } : {}) });
      } catch (e) {
        return failed(e);
      }
    },
  );

  server.registerTool(
    "stet_receipts",
    { description: "Recent signed receipts: which facts were served or attested, to whom, and their status at that time.", inputSchema: { limit: z.number().int().min(1).max(200).optional() } },
    async ({ limit }) => json(readReceipts(root).slice(-(limit ?? 20)).map((r) => r.receipt)),
  );

  server.registerTool(
    "stet_fetch",
    {
      description: "Read another company's public facts from https://<domain>/.well-known/stet.json. Checks the signature, content hashes and that each fact is still valid. verified mode (default) returns only valid facts. Writes a signed receipt.",
      inputSchema: { target: z.string().describe("domain like acme.com, or a page of that site: only its /.well-known/stet.json is read"), mode: z.enum(["verified", "annotate"]).optional() },
    },
    async ({ target, mode }) => {
      try {
        return json(await fetchVerified(root, target, { mode, agent: who(), allowPrivate: false })); // the agent picks the target: no internal hosts
      } catch (e) {
        return failed(e);
      }
    },
  );

  // The agent picks the paths: only regular files inside the fact folder, and an error never shows their text.
  // One text for a missing name, a key and any file that is no such document: the answer says nothing about the disk.
  const readFile = (p: string) => {
    try {
      const text = readInside(root, resolve(root, p)).toString("utf8");
      const dot = relative(root, resolve(root, p)).split(sep).filter((x, i, all) => x.startsWith(".") && x !== ".well-known" && !(i === 0 && x === ".stet" && ["agent", "receipts"].includes(all[1]!)));
      if (dot.length || !jsonOrLines(text)) throw new Error("not a document for this tool");
      return text;
    } catch {
      throw new Error(`${p}: no such document here. This tool reads only certificates, issuer documents and receipts (JSON) inside the fact folder (${root}), not through links and not in dot-folders. Copy it there, or run stet agent verify in a terminal`);
    }
  };

  // Deals with another agent (DEALS.md). JSON objects in and out; only the issuer's document can be a file.
  const own = async () => {
    const c = (await G()).ownCertificate(root);
    if (!c) throw new Error("this folder has no agent certificate: run stet agent self-declare, or get one issued");
    return c;
  };
  const D = () => import("./deal");
  const termsSchema = z.object({
    action: z.string(), amount: z.string(), currency: z.string(),
    items: z.array(z.object({ ref: z.string(), qty: z.number().optional(), unit: z.string().optional() })).optional(),
    facts: z.array(z.object({ origin: z.string().optional(), file: z.string(), sha256: z.string() })).optional(),
    payment: z.object({ provider: z.string(), ref: z.string() }).optional(),
    cancel: z.union([z.object({ mode: z.literal("mutual") }), z.object({ mode: z.literal("window"), hours: z.number().int() })]).optional(),
    note: z.string().optional(),
  });
  const G = () => import("./dealgate");
  type Cert = import("./agentcert").AgentCert;
  const doc = z.record(z.string(), z.unknown());
  const APPROVAL = "a stet-approval that a person signed for the draft (stet act approve)";
  // Nothing was signed: an error for the agent, with the draft that a person must approve.
  const notSigned = (r: import("./dealgate").NotSigned, draft?: string) => ({ isError: true, content: json({ ...r, ...(draft !== undefined ? { next: "Ask a person to run approve_command. Then call this tool again with the approval" + draft } : {}) }).content });
  server.registerTool(
    "stet_deal_offer",
    { description: "Sign deal terms as this agent and return the offer for the other agent. Check the other agent with stet_agent_verify first. The deal must be inside this agent's mandate: else nothing is signed. When a person must approve it (decision ask), the answer has the draft and the command for the person; call again with draft and approval.", inputSchema: { terms: termsSchema.optional(), role: z.string().optional(), to_cert: doc.optional().describe("the certificate of the agent that the offer is for: then nobody else can accept it (their side needs stet 0.24 or newer)"), draft: doc.optional().describe("instead of terms, role and to_cert: the draft of an earlier answer, unchanged"), approval: doc.optional().describe(APPROVAL) } },
    // The offer alone in the first part, to send on as it is.
    async ({ terms, role, to_cert, draft, approval }) => {
      if ((terms === undefined) === (draft === undefined)) throw new Error("give terms, or the draft of an earlier answer");
      if (draft !== undefined && (role !== undefined || to_cert !== undefined)) throw new Error("role and to_cert are in the draft already");
      const g = await G();
      const r = await g.makeOffer({ root, ...(await own()), approval }, draft !== undefined ? { draft } : { terms: terms as import("./deal").DealTerms, role, to: to_cert as unknown as Cert | undefined });
      if (g.isNotSigned(r)) return notSigned(r, r.decision === "ask" ? " and draft (draft_doc of this answer)" : undefined);
      return { content: [...json(r.deal).content, ...json({ file: r.file, ...(r.not_checked ? { not_checked: r.not_checked } : {}), ...(r.already_signed ? { already_signed: true } : {}), ...(r.warning ? { warning: r.warning } : r.deal.v === 1 ? { warning: `${(await D()).V1_OFFER}: pass to_cert` } : {}) }).content] };
    },
  );
  server.registerTool(
    "stet_deal_accept",
    { description: "Add this agent's signature to another agent's offer. Read the terms and verify the other agent first. Pass its certificate in cert: then the offer is checked before you sign (needed for a v2 offer). The deal must be inside this agent's mandate: else nothing is signed. When a person must approve it (decision ask), call again with the approval. The same offer again gives the deal that was signed before.", inputSchema: { offer: doc, role: z.string().optional(), cert: doc.optional(), issuer_file: z.string().optional().describe("stet-issuer.json inside the fact folder: needed for a certificate that Stet issued, unless online is true"), online: z.boolean().optional().describe("true: ask the registry about the other agent's certificate"), approval: doc.optional().describe(APPROVAL) } },
    // The deal alone in the first part, to send on as it is; what was checked in a second part.
    async ({ offer, role, cert, issuer_file, online, approval }) => {
      const g = await G();
      const issuer = issuer_file === undefined ? undefined : (parseSigned(readFile(issuer_file)) as import("./issuer").IssuerDoc);
      const r = await g.acceptOffer({ root, ...(await own()), approval }, { offer: offer as unknown as import("./deal").Deal, role, certs: cert ? [cert as unknown as Cert] : [], issuer, online: online ? { forAgent: true } : undefined });
      if (g.isNotSigned(r)) return notSigned(r, r.decision === "ask" ? "" : undefined);
      return { content: [...json(r.deal).content, ...json({ offer_signature: cert ? "valid" : "not_checked", file: r.file, ...(r.not_checked?.length ? { not_checked: r.not_checked } : {}), ...(r.already_signed ? { already_signed: true } : {}), ...(r.warning ? { warning: r.warning } : {}) }).content] };
    },
  );
  server.registerTool(
    "stet_deal_verify",
    { description: "Check a signed deal or deal bundle: both signatures, both mandates and limits, approvals and cancel records. Returns valid, cancelled, disputed or invalid, and in not_checked what this check could not see: read these points before you rely on a valid deal. Read-only; no network unless online is true.", inputSchema: { deal: z.record(z.string(), z.unknown()), certs: z.array(z.record(z.string(), z.unknown())).optional(), records: z.array(z.record(z.string(), z.unknown())).optional(), issuer_file: z.string().optional().describe("stet-issuer.json inside the fact folder: needed for certificates that Stet issued"), cancel_received: z.string().optional().describe("the UTC time when you received the cancel record, for a cancel of one side inside its window"), online: z.boolean().optional().describe("true: ask the registry how each certificate stood on the deal date"), strict: z.boolean().optional().describe("true: strict_failed when a point is not checked. Use it when a decision depends on the result.") } },
    async ({ deal, certs, records, issuer_file, cancel_received, online, strict }) => {
      const issuer = issuer_file === undefined ? undefined : (parseSigned(readFile(issuer_file)) as import("./issuer").IssuerDoc);
      const doc = deal as Record<string, unknown>;
      const isBundle = doc.type === "stet-deal-bundle";
      const d = await D();
      const theDeal = (isBundle ? doc.deal : doc) as import("./deal").Deal;
      const all = [...((isBundle ? doc.certificates : []) as never[]), ...((certs ?? []) as never[])];
      const v = d.verifyDeal(theDeal, { certs: all, certChecks: online ? await d.checkDealCerts(theDeal, all, { forAgent: true }) : undefined, records: [...((isBundle ? doc.records : []) as never[]), ...((records ?? []) as never[])], issuer, cancelReceived: cancel_received });
      return json(strict && v.not_checked.length ? { ...v, strict_failed: true } : v);
    },
  );

  server.registerTool(
    "stet_agent_verify",
    {
      description: "Check another agent's Stet certificate: who owns it, what it may do and up to which amount, and whether the certificate is valid (signature, Stet root, expiry, revocation, log, domain). Read-only; uses the network unless offline. valid is true only for a Stet Certified agent.",
      inputSchema: {
        target: z.string().describe("serial (sac_YYYY_NNNNNN), agent id (agent:<domain>/<name>), operator domain, certificate URL, or a file inside the fact folder"),
        registry: z.string().optional().describe("default STET_REGISTRY of this server, else the public registry. Only these two are accepted"),
        offline: z.boolean().optional(),
        issuer_file: z.string().optional().describe("stet-issuer.json inside the fact folder, for offline checks"),
        strict: z.boolean().optional().describe("true: fail (strict_unchecked) when revocation, log or domain could not be checked, or the revocation list is out of date. Use it when a decision depends on the result."),
        receipts_file: z.string().optional().describe("receipts file (jsonl) of this agent inside the fact folder, checked against the certificate"),
        act: z.string().optional().describe("with receipts_file: 'all' or one act receipt id. Adds acts: per past action, authorization (what supported it before it ran) and applicability (was it still in force then). Never changes valid."),
      },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ target, registry, offline, issuer_file, strict, receipts_file, act }) => {
      try {
        // The root is pinned, so another registry could only be a copy of the right one, perhaps an old one.
        const chosen = chosenRegistry();
        if (registry !== undefined && ![chosen, DEFAULT_REGISTRY].some((r) => normRegistry(r) === normRegistry(registry))) throw new Error(`registry: this tool asks only the registry that the operator of this server set (STET_REGISTRY) or the public one (${DEFAULT_REGISTRY}). Leave registry out, or ask a person to run stet agent verify --registry in a terminal`);
        if (act !== undefined && !receipts_file) throw new Error("act needs receipts_file");
        const report = await verifyTarget(target, { registry, offline, issuerFile: issuer_file, receiptsFile: receipts_file, act, readFile, forAgent: true });
        return json(strict ? applyStrict(report) : report);
      } catch (e) {
        return failed(e);
      }
    },
  );

  await server.connect(new StdioServerTransport());
}
