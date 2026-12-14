// Compare two receipts of one log (RECEIPTS.md, Sequence numbers, since 0.17). Two receipts that both verify with the
// log's key and claim the same place in the log, but differ, show that the key signed two histories:
// - same seq, different receipt: equivocation (needs receipts.seq)
// - same prev, different receipt: fork (works for every log, seq or not)
// No network, no folder: anyone with the two receipts and the pinned public key can run it.
// SECURITY CODE: a false "distinct" hides a forked log. Fail closed on anything that does not verify.
import { canonical, verifyCanonical, type Receipt } from "./receipts";

export type CompareResult = "same" | "equivocation" | "fork" | "distinct";

export interface ReceiptSummary {
  id: string;
  seq?: number;
  prev: string | null;
  ts: string;
}

export interface CompareReport {
  ok: boolean; // signatures and form fine, no equivocation, no fork
  result?: CompareResult; // absent when a receipt did not verify
  problems: string[];
  a?: ReceiptSummary;
  b?: ReceiptSummary;
}

/**
 * One receipt from a file's text: a receipt JSON object (one line or pretty-printed), or a stet-receipt-proof
 * (its `receipt` line). Throws on anything else.
 */
export function receiptFromText(text: string): Receipt {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error("not JSON (give one receipt line, or a proof from stet receipts prove)");
  }
  if (doc && typeof doc === "object" && !Array.isArray(doc) && (doc as { type?: unknown }).type === "stet-receipt-proof") {
    const line = (doc as { receipt?: unknown }).receipt;
    if (typeof line !== "string") throw new Error("the proof has no receipt line");
    return receiptFromText(line);
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error("not a receipt object");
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

/** Signed by the log key, or (act receipts checked by stet gateway) by the gateway key, as in verifyLines. */
function signedBy(r: Receipt, publicPem: string, gatewayPem?: string): boolean {
  const { sig, ...rest } = r;
  if (verifyCanonical(rest, sig, publicPem, { allowP256: true })) return true;
  return gatewayPem !== undefined && r.kind === "act" && r.checked_by === "gateway" && verifyCanonical(rest, sig, gatewayPem, { allowP256: true });
}

const summary = (r: Receipt): ReceiptSummary => ({ id: r.id, ...(r.seq !== undefined ? { seq: r.seq } : {}), prev: r.prev, ts: r.ts });

export function compareReceipts(a: Receipt, b: Receipt, publicPem: string, gatewayPem?: string): CompareReport {
  const problems = [...formProblems(a, "a"), ...formProblems(b, "b")];
  if (!problems.length) {
    if (!signedBy(a, publicPem, gatewayPem)) problems.push("a: signature does not match the key");
    if (!signedBy(b, publicPem, gatewayPem)) problems.push("b: signature does not match the key");
  }
  if (problems.length) return { ok: false, problems };
  // Same receipt = same signed content: canonical JSON without sig (file formatting does not matter, and ES256 is
  // randomized, so one body signed twice has two different sig values but is still one receipt).
  const body = (r: Receipt) => {
    const { sig: _sig, ...rest } = r;
    return canonical(rest);
  };
  if (body(a) === body(b)) return { ok: true, result: "same", problems: [], a: summary(a), b: summary(b) };
  if (a.seq !== undefined && a.seq === b.seq) {
    return { ok: false, result: "equivocation", problems: [`equivocation: two different receipts signed for seq ${a.seq}`], a: summary(a), b: summary(b) };
  }
  if (a.prev === b.prev) {
    return { ok: false, result: "fork", problems: [`fork: two different receipts signed after the same line (prev ${a.prev === null ? "null, both claim to be the first line" : `${a.prev.slice(0, 16)}…`})`], a: summary(a), b: summary(b) };
  }
  return { ok: true, result: "distinct", problems: [], a: summary(a), b: summary(b) };
}
