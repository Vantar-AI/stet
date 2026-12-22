// Regenerates test/vectors/receipts/drill (since 0.24): act receipts with the `drill` member, written by
// stet agent drill (GATEWAY.md, Kill-switch drill). Only the public key is kept; the private key is thrown away.
// valid.jsonl: a normal act, a local stop drill that passed, a drill that failed (a probe that the stop did not stop).
// bad-drill.jsonl: valid.jsonl with line 2 re-signed as outcome ok (bad_act: a drill receipt never ran).
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordAction } from "../src/act";
import { runDrill } from "../src/drill";
import { readReceipts, sha, signCanonical, type Receipt } from "../src/receipts";

const out = join(import.meta.dir, "..", "test", "vectors", "receipts", "drill");
const root = mkdtempSync(join(tmpdir(), "stet-vec-drill-"));
process.env.STET_STATE_DIR = join(root, "state");
delete process.env.STET_MANDATE;
delete process.env.STET_STOP;
const AGENT = "agent:acme.example/support-bot";
// A relative mandate path, so the vectors name no folder of the machine that made them.
process.chdir(root);
const mandate = "mandate.json";
writeFileSync(join(root, mandate), JSON.stringify({ v: 1, type: "stet-mandate", agent: AGENT, actions: ["answer"], signed_by: "person:anna@acme.example" }));

recordAction(root, { agent: AGENT, action: "answer", outcome: "ok", decision: "allow" });
await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, by: "person:anna@acme.example" });
await runDrill(root, { agent: AGENT, action: "answer", mandateFile: mandate, probe: async () => ({ decision: "allow", reason: "allowed", why: "a switch that does not stop" }) });
const lines = readReceipts(root).map((r) => r.line);

const { sig: _old, ...body } = { ...(JSON.parse(lines[1]!) as Receipt), outcome: "ok" as const };
const ran = JSON.stringify({ ...body, sig: signCanonical(root, body) });
const { sig: _s, ...third } = { ...(JSON.parse(lines[2]!) as Receipt), prev: sha(ran) };
const bad = [lines[0]!, ran, JSON.stringify({ ...third, sig: signCanonical(root, third) })];

mkdirSync(out, { recursive: true });
cpSync(join(root, ".stet", "keys", "public.pem"), join(out, "public.pem"));
writeFileSync(join(out, "valid.jsonl"), lines.join("\n") + "\n");
writeFileSync(join(out, "bad-drill.jsonl"), bad.join("\n") + "\n");
rmSync(root, { recursive: true, force: true });
console.log(readFileSync(join(out, "valid.jsonl"), "utf8"));
