// Regenerates test/vectors/evidence: one tester key (public half only), one signed stet-evidence statement,
// and a tampered copy. The private key lives in memory only.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { addKey, signStatement, statementSha } from "../src/evidence";
import { generateEd25519, privateKeyFromPem } from "../src/keys";

process.env.STET_TEST = "1";
process.env.STET_TODAY = "2026-12-01";
const out = join(import.meta.dir, "..", "test", "vectors", "evidence");
mkdirSync(out, { recursive: true });
const k = generateEd25519();
const keys = addKey(undefined, "redteam.example", k.publicPem, "2027-12-31");
const s = signStatement(privateKeyFromPem(k.privatePem), {
  agent: "agent:acme.example/support-bot",
  build: "5b0c3f1e9a7d4c2b8e6f0a1d3c5e7f9b2a4c6e8f0d1b3a5c7e9f1a3b5c7d9e0f",
  prompts: "9e1d2c3b4a5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9",
  kind: "redteam",
  by: "org:redteam.example",
  reportBytes: Buffer.from("example red-team report\n"),
  reportUri: "https://redteam.example/reports/acme-support-bot-2026-12.pdf",
  expires: "2027-03-01",
  summary: { tests: 120, pass: 117, fail: 3, framework_ids: ["AML.T0051.000", "AML.T0051.001", "AML.T0054", "AML.M0020", "B001", "B002"] },
});
const write = (f: string, v: unknown) => writeFileSync(join(out, f), JSON.stringify(v, null, 2) + "\n");
write("stet-evidence-keys.json", keys);
write("statement.json", s);
writeFileSync(join(out, "statement.sha256"), statementSha(s) + "\n");
write("tampered.json", { ...s, summary: { ...s.summary, pass: 120, fail: 0 } });
console.log(`wrote ${out}`);
