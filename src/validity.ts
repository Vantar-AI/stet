// Validity of a fact file = the certificate rules (spec.ts) + the text must be the text that was checked.
import { sep } from "node:path";
import { highRiskPath, pinStatus } from "./anchor";
import { badSigner } from "./people";
import type { FactFile } from "./scan";
import { contentHash, today, validity, type Validity } from "./spec";

export type FactValidity = Validity | { valid: false; reason: "changed" | "bad_signer" | "policy_changed" | "risk_policy" | "no_hash" };

/** The folder root of a scanned file, or undefined for facts that do not come from a folder (fetched ones). */
export function rootOf(f: Partial<Pick<FactFile, "abs" | "path">>): string | undefined {
  if (!f.abs || !f.path) return undefined;
  const tail = "/" + f.path;
  const abs = f.abs.split(sep).join("/"); // a backslash is a separator on Windows only, else part of the name
  return abs.endsWith(tail) ? f.abs.slice(0, f.abs.length - tail.length) || sep : undefined;
}

export function factValidity(f: Pick<FactFile, "cert" | "body"> & Partial<Pick<FactFile, "abs" | "path" | "asked">>, on: string = today()): FactValidity {
  const root = rootOf(f);
  if (!root && f.abs && f.path) throw new Error(`${f.abs} is not ${f.path} of a folder: its signature and policy cannot be checked`); // never skip them
  // The signing policy (people.yml, risk.high_paths) differs from the one pinned outside the folder: trust nothing.
  if (root && pinStatus(root).state === "changed") return { valid: false, reason: "policy_changed" };
  const v = validity(f.cert, on);
  if (!v.valid) return v;
  if (f.cert?.content_sha256 && contentHash(f.body) !== f.cert.content_sha256) return { valid: false, reason: "changed" };
  // A high-risk fact must carry the hash of the text it was checked with: without it the text could be anything.
  if (f.cert?.risk === "high" && !f.cert.content_sha256) return { valid: false, reason: "no_hash" };
  if (root && f.path && f.cert?.risk !== "high" && highRiskPath(root, f.path, f.asked)) return { valid: false, reason: "risk_policy" };
  if (root && f.path && badSigner(root, f.path, f.cert)) return { valid: false, reason: "bad_signer" };
  return v;
}
