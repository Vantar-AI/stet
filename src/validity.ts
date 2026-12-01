// Validity of a fact file = the certificate rules (spec.ts) + the text must be the text that was checked.
import type { FactFile } from "./scan";
import { contentHash, today, validity, type Validity } from "./spec";

export type FactValidity = Validity | { valid: false; reason: "changed" };

export function factValidity(f: Pick<FactFile, "cert" | "body">, on: string = today()): FactValidity {
  const v = validity(f.cert, on);
  if (!v.valid || !f.cert?.content_sha256) return v;
  return contentHash(f.body) === f.cert.content_sha256 ? v : { valid: false, reason: "changed" };
}
