// Compare two receipts of one log (RECEIPTS.md, Sequence numbers, since 0.17). Two receipts that both verify with the
// log's key and claim the same place in the log, but differ, show that the key signed two histories:
// - same id, different receipt: rewrite (a line was signed again, for example after an earlier line was removed)
// - same seq, different receipt: equivocation (needs receipts.seq)
// - same prev, different receipt: fork (works for every log, seq or not)
// "Two signed lines claim one place" is what it shows. On one host with a local disk Stet 0.17 does not write such
// lines by accident; older versions (two writers at once) and shared or synced folders can (RECEIPTS.md).
// A gateway key can serve more than one log. A match on seq alone or on "first line" alone, where the gateway key
// signed a side, is mixed_signers (cannot judge), not an accusation. A match on id or on a non-null prev is not
// explained by that: those belong to one log.
// No network, no folder: anyone with the two receipts and the pinned public key can run it.
// SECURITY CODE: a false "distinct" hides a forked log. Fail closed on anything that does not verify.
import { createPublicKey } from "node:crypto";
import { canonical, verifyCanonical, type Receipt } from "./receipts";
import { AmbiguousJson, parseSigned } from "./strict-json";

export type CompareResult = "same" | "rewrite" | "equivocation" | "fork" | "mixed_signers" | "distinct";

export interface ReceiptSummary {
  id: string;
  signer: "log" | "gateway"; // which pinned key verified it
  seq?: number;
  prev: string | null;
  ts: string;
}

export interface CompareReport {
  ok: boolean; // signatures and form fine, and the two receipts do not claim one place
  result?: CompareResult; // absent when a receipt did not verify
  problems: string[];
  a?: ReceiptSummary;
  b?: ReceiptSummary;
}

/** Larger input is refused: a receipt is a few KB; a proof adds one hash per tree level. */
export const MAX_RECEIPT_TEXT = 1_000_000;

/**
 * One receipt from a file's text: a receipt JSON object (one line or pretty-printed), or a stet-receipt-proof
 * (its `receipt` line; a proof inside a proof is refused). Throws on anything else.
 */
export function receiptFromText(text: string, inProof = false): Receipt {
  if (text.length > MAX_RECEIPT_TEXT) throw new Error(`too large (over ${MAX_RECEIPT_TEXT} characters): give one receipt line or one proof`);
  let doc: unknown;
  try {
    doc = parseSigned(text);
  } catch (e) {
    if (e instanceof AmbiguousJson) throw e;
    throw new Error("not JSON (give one receipt line, or a proof from stet receipts prove)");
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error("not a receipt object");
  const d = doc as Record<string, unknown>;
  if (d.type === "stet-receipt-proof") {
    if (inProof) throw new Error("a proof inside a proof is not a receipt");
    if (typeof d.receipt !== "string") throw new Error("the proof has no receipt line");
    return receiptFromText(d.receipt, true);
  }
  if (typeof d.ts !== "string" || typeof d.kind !== "string") throw new Error("not a receipt object (no ts or kind)");
  return doc as Receipt;
}

function formProblems(r: Receipt, label: string): string[] {
  const p: string[] = [];
  if (r.v !== 1) p.push(`${label}: not a receipt v1`);
  if (typeof r.id !== "string" || !r.id) p.push(`${label}: no id`);
  if (!(r.prev === null || (typeof r.prev === "string" && /^[0-9a-f]{64}$/.test(r.prev)))) p.push(`${label}: prev must be null or a sha256 hex`);
  if (r.seq !== undefined && !(Number.isSafeInteger(r.seq) && r.seq >= 0)) p.push(`${label}: seq must be a whole number from 0`);
  return p;
}

/** Which pinned key signed it: the log key, or (act receipts checked by stet gateway) the gateway key, as in verifyLines. */
function signer(r: Receipt, publicPem: string, gatewayPem?: string): "log" | "gateway" | undefined {
  const { sig, ...rest } = r;
  if (verifyCanonical(rest, sig, publicPem, { allowP256: true })) return "log";
  if (gatewayPem !== undefined && r.kind === "act" && r.checked_by === "gateway" && verifyCanonical(rest, sig, gatewayPem, { allowP256: true })) return "gateway";
  return undefined;
}

const summary = (r: Receipt, by: "log" | "gateway"): ReceiptSummary => ({ id: r.id, signer: by, ...(r.seq !== undefined ? { seq: r.seq } : {}), prev: r.prev, ts: r.ts });

export function compareReceipts(a: Receipt, b: Receipt, publicPem: string, gatewayPem?: string): CompareReport {
  const problems: string[] = [];
  for (const [name, pem] of [["--key", publicPem], ["--gateway-key", gatewayPem]] as const) {
    if (pem === undefined) continue;
    try {
      createPublicKey(pem);
    } catch {
      problems.push(`${name} is not a public key (PEM)`);
    }
  }
  if (problems.length) return { ok: false, problems };
  problems.push(...formProblems(a, "a"), ...formProblems(b, "b"));
  const sa = problems.length ? undefined : signer(a, publicPem, gatewayPem);
  const sb = problems.length ? undefined : signer(b, publicPem, gatewayPem);
  if (!problems.length) {
    if (!sa) problems.push("a: signature does not match the key");
    if (!sb) problems.push("b: signature does not match the key");
  }
  if (problems.length || !sa || !sb) return { ok: false, problems };
  const A = summary(a, sa);
  const B = summary(b, sb);
  // Same receipt = same signed content: canonical JSON without sig (file formatting does not matter, and ES256 is
  // randomized, so one body signed twice has two different sig values but is still one receipt).
  const body = (r: Receipt) => {
    const { sig: _sig, ...rest } = r;
    return canonical(rest);
  };
  if (body(a) === body(b)) return { ok: true, result: "same", problems: [], a: A, b: B };
  // Places that only one log can have, whoever signed: a random id, or prev = the hash of a line of that log.
  if (a.id === b.id) {
    return { ok: false, result: "rewrite", problems: [`rewrite: receipt ${a.id} was signed twice with different content`], a: A, b: B };
  }
  const sameSeq = a.seq !== undefined && a.seq === b.seq;
  const samePrev = a.prev !== null && a.prev === b.prev; // the hash of a line of one log: not explained by a shared gateway key
  const bothFirst = a.prev === null && b.prev === null;
  const gatewaySide = sa === "gateway" || sb === "gateway";
  if (sameSeq && (samePrev || !gatewaySide)) {
    return { ok: false, result: "equivocation", problems: [`equivocation: two different receipts signed for seq ${a.seq}`], a: A, b: B };
  }
  if (samePrev) {
    return { ok: false, result: "fork", problems: [`fork: two different receipts signed after the same line (prev ${a.prev!.slice(0, 16)}…)`], a: A, b: B };
  }
  // seq n and "first line" (prev null) exist in every log: when the gateway key signed either side, two logs that
  // share one gateway key explain the match, so it is not an accusation.
  if ((sameSeq || bothFirst) && gatewaySide) {
    return { ok: false, result: "mixed_signers", problems: ["mixed_signers: the two receipts claim one place, but the gateway key signed at least one, and a gateway key can serve more than one log: check the full log"], a: A, b: B };
  }
  if (bothFirst) {
    return { ok: false, result: "fork", problems: ["fork: two different receipts both signed as the first line (prev null)"], a: A, b: B };
  }
  return { ok: true, result: "distinct", problems: [], a: A, b: B };
}
