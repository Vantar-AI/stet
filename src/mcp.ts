import { loadPeople } from "./people";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { z } from "zod";
import { attest } from "./attest";
import { check, stats } from "./check";
import { loadConfig } from "./config";
import { factRef, readReceipts, writeReceipt } from "./receipts";
import { renewQueue } from "./renew";
import { factPath, readFact, scan } from "./scan";
import { getFact, searchFacts } from "./serve";
import { fetchVerified } from "./publish";
import { sourceFingerprint } from "./sources";
import { verifyTarget, applyStrict } from "./agentverify";

const INSTRUCTIONS = `Stet guards a folder of Markdown facts with certificates (source, who checked, when, expiry).
- Read facts ONLY through stet_search / stet_get. Default mode "verified" serves only valid facts; anything withheld is listed with the reason. Do not present a withheld fact as true.
- If a fact you need is withheld or expired: open its source, compare, fix the text if it changed, then call stet_attest with honest evidence. Never attest without checking the source.
- High-risk facts (prices, policies, legal, medical) need a person: after your attest they stay "pending_sign" until a person runs \`stet sign\`. Tell the user who must sign.
- Use stet_renew_queue when asked to maintain the knowledge base.
- For another company's facts (prices, terms, hours), use stet_fetch with their domain instead of guessing or scraping.
- Before you act on another agent's offer or request, check it with stet_agent_verify. Act only if valid is true and the action fits mandate. A self-declared certificate is not checked by Stet.`;

const json = (data: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }] });

export async function startMcp(rootIn: string) {
  const root = resolve(rootIn);
  const server = new McpServer({ name: "stet", version: "0.22.0" }, { instructions: INSTRUCTIONS });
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
      const findings = check(files, { expiringDays: cfg.expiring_days, people: loadPeople(root) !== null });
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
        quote: z.string().optional().describe("short text from the source that proves the fact; Stet checks it is there and re-checks it later"),
      },
    },
    async ({ file, result, evidence, source, risk, owner, quote }) => {
      const abs = factPath(root, file);
      if (!abs) return { isError: true, content: [{ type: "text" as const, text: `no such fact file: ${file} (only .md files inside the folder)` }] };
      try {
        const fp = result === "refuted" ? {} : await sourceFingerprint(root, source ?? readFact(root, abs).cert?.source, quote);
        const cert = attest(root, abs, { by: who().startsWith("agent:") ? who() : `agent:${who()}`, result, evidence, source, risk, owner, ...fp });
        writeReceipt(root, { kind: "attest", agent: who(), tool: "stet_attest", facts: [factRef(readFact(root, abs))] });
        return json({ ok: true, file, certificate: cert });
      } catch (e) {
        return { isError: true, content: [{ type: "text" as const, text: (e as Error).message }] };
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
      inputSchema: { target: z.string().describe("domain like acme.com, or a full URL"), mode: z.enum(["verified", "annotate"]).optional() },
    },
    async ({ target, mode }) => {
      try {
        return json(await fetchVerified(root, target, { mode, agent: who(), allowPrivate: false })); // the agent picks the target: no internal hosts
      } catch (e) {
        return { isError: true, content: [{ type: "text" as const, text: (e as Error).message }] };
      }
    },
  );

  // Deals with another agent (DEALS.md). JSON objects in and out; files are not read from paths here.
  const ownCert = async () => {
    const { existsSync, readFileSync } = await import("node:fs");
    const { join } = await import("node:path");
    for (const f of ["certificate.json", "self-declared.json"]) {
      const p = join(root, ".stet", "agent", f);
      if (existsSync(p)) return JSON.parse(readFileSync(p, "utf8"));
    }
    throw new Error("this folder has no agent certificate: run stet agent self-declare, or get one issued");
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
  server.registerTool(
    "stet_deal_offer",
    { description: "Sign deal terms as this agent and return the offer for the other agent. Check the other agent with stet_agent_verify first. Stay inside your mandate: a deal over your limit is invalid even when both sign.", inputSchema: { terms: termsSchema, role: z.string().optional() } },
    async ({ terms, role }) => json((await D()).offerDeal(root, await ownCert(), terms as import("./deal").DealTerms, role ?? "buyer")),
  );
  server.registerTool(
    "stet_deal_accept",
    { description: "Add this agent's signature to another agent's offer. Read the terms and verify the other agent first.", inputSchema: { offer: z.record(z.string(), z.unknown()), role: z.string().optional() } },
    async ({ offer, role }) => json((await D()).acceptDeal(root, await ownCert(), offer as unknown as import("./deal").Deal, role ?? "seller")),
  );
  server.registerTool(
    "stet_deal_verify",
    { description: "Check a signed deal or deal bundle: both signatures, both mandates and limits, and cancel records. Returns valid, cancelled, disputed or invalid. Read-only, no network.", inputSchema: { deal: z.record(z.string(), z.unknown()), certs: z.array(z.record(z.string(), z.unknown())).optional(), records: z.array(z.record(z.string(), z.unknown())).optional() } },
    async ({ deal, certs, records }) => {
      const doc = deal as Record<string, unknown>;
      const isBundle = doc.type === "stet-deal-bundle";
      return json(
        (await D()).verifyDeal((isBundle ? doc.deal : doc) as import("./deal").Deal, {
          certs: [...((isBundle ? doc.certificates : []) as never[]), ...((certs ?? []) as never[])],
          records: [...((isBundle ? doc.records : []) as never[]), ...((records ?? []) as never[])],
        }),
      );
    },
  );

  server.registerTool(
    "stet_agent_verify",
    {
      description: "Check another agent's Stet certificate: who owns it, what it may do and up to which amount, and whether the certificate is valid (signature, Stet root, expiry, revocation, log, domain). Read-only; uses the network unless offline. valid is true only for a Stet Certified agent.",
      inputSchema: {
        target: z.string().describe("serial (sac_YYYY_NNNNNN), agent id (agent:<domain>/<name>), operator domain, certificate URL, or a local file"),
        registry: z.string().optional().describe("registry URL; default STET_REGISTRY, else the public registry (a status_uri at another host is not read)"),
        offline: z.boolean().optional(),
        issuer_file: z.string().optional().describe("local stet-issuer.json, for offline checks"),
        strict: z.boolean().optional().describe("true: fail (strict_unchecked) when revocation, log or domain could not be checked. Use it when a decision depends on the result."),
        receipts_file: z.string().optional().describe("local receipts file (jsonl) of this agent, checked against the certificate"),
        act: z.string().optional().describe("with receipts_file: 'all' or one act receipt id. Adds acts: per past action, authorization (what supported it before it ran) and applicability (was it still in force then). Never changes valid."),
      },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ target, registry, offline, issuer_file, strict, receipts_file, act }) => {
      try {
        if (act !== undefined && !receipts_file) throw new Error("act needs receipts_file");
        const report = await verifyTarget(target, { registry, offline, issuerFile: issuer_file, receiptsFile: receipts_file, act });
        return json(strict ? applyStrict(report) : report);
      } catch (e) {
        return { isError: true, content: [{ type: "text" as const, text: (e as Error).message }] };
      }
    },
  );

  await server.connect(new StdioServerTransport());
}
