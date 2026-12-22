// Read-only scan before a release: which certificate files in a folder fail the shape check of this version?
//
//   bun scripts/cert-shape-scan.ts <folder> [--json]
//
// It reads every .json file under the folder (a registry checkout, a folder of certificates), takes the certificate
// from a registry entry or a presentation, and runs certShapeProblems. It writes nothing and calls no network.
// Per file: `problems` (bad_format today), `warnings` (accepted only because `issued` is before
// LEGACY_SUMMARY_BEFORE) and `after_cutoff` (what the same certificate would fail with if issued on or after that
// date: fix these in the mandate before the next renewal). Exit 1 when a file has problems, else 0.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { certShapeProblems } from "../src/agentcert";
import { unwrapCertificate } from "../src/disclose";
import { LEGACY_SUMMARY_BEFORE } from "../src/mandate";

const args = process.argv.slice(2);
const json = args.includes("--json");
const dir = args.find((a) => !a.startsWith("--"));
if (!dir) {
  console.error("usage: bun scripts/cert-shape-scan.ts <folder> [--json]");
  process.exit(2);
}

const walk = (d: string, out: string[] = []): string[] => {
  for (const f of readdirSync(d).sort()) {
    if (f === "node_modules" || f === ".git") continue;
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (f.endsWith(".json")) out.push(p);
  }
  return out;
};

const files: { file: string; serial?: string; issued?: string; problems: string[]; warnings: string[]; after_cutoff: string[] }[] = [];
let other = 0;
for (const file of walk(resolve(dir))) {
  let doc: unknown;
  try {
    doc = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    other++;
    continue;
  }
  const inner = doc && typeof doc === "object" && !Array.isArray(doc) && "certificate" in doc ? (doc as { certificate: unknown }).certificate : doc;
  const isCert = (v: unknown) => !!v && typeof v === "object" && (v as { type?: unknown }).type === "stet-agent-cert";
  if (!isCert(inner)) {
    other++;
    continue;
  }
  // The wrapper rule of stet agent verify first; a wrapper it refuses is reported with the certificate inside.
  const cert = isCert(unwrapCertificate(doc)) ? unwrapCertificate(doc) : (inner as never);
  const warnings: string[] = [];
  const problems = certShapeProblems(cert, warnings);
  if (cert !== (unwrapCertificate(doc) as unknown)) problems.unshift("the wrapper is not a presentation or a registry entry with the certificate's serial and agent");
  const strict = certShapeProblems({ ...(cert as object), issued: LEGACY_SUMMARY_BEFORE });
  files.push({ file, serial: (cert as { serial?: string }).serial, issued: (cert as { issued?: string }).issued, problems, warnings, after_cutoff: strict.filter((p) => !problems.includes(p)) });
}

const fail = files.filter((f) => f.problems.length).length;
const warn = files.filter((f) => !f.problems.length && (f.warnings.length || f.after_cutoff.length)).length;
if (json) console.log(JSON.stringify({ folder: resolve(dir), cutoff: LEGACY_SUMMARY_BEFORE, certificates: files.length, other_files: other, fail, warn, files }, null, 2));
else {
  for (const f of files) {
    const mark = f.problems.length ? "FAIL" : f.warnings.length || f.after_cutoff.length ? "WARN" : "ok  ";
    console.log(`${mark} ${f.file}${f.serial ? ` (${f.serial}, issued ${f.issued})` : ""}`);
    for (const p of f.problems) console.log(`       problem: ${p}`);
    for (const p of f.after_cutoff) console.log(`       fails when issued from ${LEGACY_SUMMARY_BEFORE.slice(0, 10)}: ${p}`);
  }
  console.log(`${files.length} certificate file(s): ${fail} fail, ${warn} with a warning, ${files.length - fail - warn} ok; ${other} other .json file(s) skipped`);
}
process.exit(fail ? 1 : 0);
