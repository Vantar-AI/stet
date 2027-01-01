// Stet receipts as SCITT Signed Statements (RFC 9943 section 6): one COSE_Sign1 per receipt line.
// Mapping and gaps against draft-thaha-scitt-agent-execution-evidence-03: docs/scitt-mapping.md.
// The JSONL receipt log stays the main format; a statement is a second, signed envelope around one line.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { CborValue } from "./cbor";
import { parseSigned } from "./strict-json";
import { coseAlgFor, CWT, H, parseSign1, signSign1, verifySign1 } from "./cose";
import { stetDir } from "./config";
import { keyFingerprint, publicKeyAlg, publicPemOf, verifyWith, type SigningKey } from "./keys";
import { verifyLines, type Receipt } from "./receipts";

/** Content type (COSE header label 3) of the payload: one Stet receipt line, the exact UTF-8 bytes. */
export const SCITT_CONTENT_TYPE = "application/vnd.stet.receipt.v1+json";

export interface Statement {
  id: string; // receipt id
  index: number; // 0-based line number in the log
  bytes: Buffer; // tagged COSE_Sign1
}

/** The issuer (CWT iss) to use: an explicit value, else the agent id in .stet/agent/request.json. */
export function defaultIssuer(root: string, explicit?: string): string | undefined {
  if (explicit) return explicit;
  const req = join(stetDir(root), "agent", "request.json");
  if (!existsSync(req)) return undefined;
  try {
    const id = (JSON.parse(readFileSync(req, "utf8")) as { agent?: { id?: unknown } }).agent?.id;
    return typeof id === "string" && id ? id : undefined;
  } catch {
    return undefined;
  }
}

/** kid: sha256 of the receipt public key (SPKI DER), 32 bytes. The same value as `key_sha256` elsewhere in Stet. */
export const kidOf = (publicPem: string) => Buffer.from(keyFingerprint(publicPem), "hex");

/** iat in whole seconds from an ISO time, or undefined when the time does not parse. */
const seconds = (ts: string) => {
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : undefined;
};

/** Sign one receipt line as a SCITT Signed Statement. The line must be a receipt signed by the same key. */
export function statementFor(line: string, priv: SigningKey, issuer: string): Buffer {
  const r = JSON.parse(line) as Receipt;
  const pub = publicPemOf(priv);
  const { sig, ...body } = r;
  if (!verifyWith(pub, body, sig, { allowP256: true })) throw new Error(`receipt ${r.id ?? "?"} is not signed by this key: only the key that wrote a receipt may export it`);
  if (typeof r.agent !== "string" || !r.agent) throw new Error(`receipt ${r.id ?? "?"} has no agent`);
  const claims = new Map<CborValue, CborValue>([
    [CWT.iss, issuer],
    [CWT.sub, r.agent],
  ]);
  const iat = seconds(r.ts);
  if (iat !== undefined && iat >= 0) claims.set(CWT.iat, iat);
  const prot = new Map<CborValue, CborValue>([
    [H.alg, coseAlgFor(publicKeyAlg(pub))!],
    [H.content_type, SCITT_CONTENT_TYPE],
    [H.kid, kidOf(pub)],
    [H.cwt_claims, claims],
  ]);
  return signSign1(priv, prot, Buffer.from(line, "utf8"));
}

/** One statement per line, in log order. Throws when a line is not signed by `priv` (nothing is exported then). */
export function exportStatements(lines: string[], priv: SigningKey, issuer: string): Statement[] {
  if (!issuer) throw new Error("no issuer: pass --issuer <agent id or URL>");
  return lines.map((line, index) => ({ id: (JSON.parse(line) as Receipt).id, index, bytes: statementFor(line, priv, issuer) }));
}

export type ScittProblem =
  | "scitt_bad_cose" // not a deterministic, tagged COSE_Sign1
  | "scitt_bad_header" // alg, content type, kid or CWT claims missing or wrong
  | "scitt_wrong_key" // kid is not the sha256 of the given public key
  | "scitt_bad_signature" // the COSE signature does not verify
  | "scitt_bad_receipt" // the payload is not a receipt signed by the same key
  | "scitt_claims_mismatch" // sub is not the receipt's agent, or iat is not its ts
  | "scitt_payload_mismatch" // no line in the JSONL log has this id with exactly these bytes
  | "scitt_duplicate" // two statements for the same receipt
  | "scitt_missing"; // a line of the log has no statement (directory input only)

export interface ScittResult {
  ok: boolean;
  count: number;
  issuer?: string[];
  // plus the JSONL log's own problems (bad_signature, broken_chain, bad_json), merged by the CLI
  problems: { id: string; problem: ScittProblem | import("./receipts").VerifyResult["problems"][number]["problem"]; detail?: string }[];
}

// Only these protected header labels and CWT claims are allowed: anything else (crit, unknown labels) is refused.
const PROTECTED_LABELS = new Set<CborValue>([H.alg, H.content_type, H.kid, H.cwt_claims]);
const CWT_KEYS = new Set<CborValue>([CWT.iss, CWT.sub, CWT.iat]);

/**
 * Verify statements against a public key and, when `lines` is given, against the JSONL log they came from.
 * `name` labels each statement in problems (its file name). `complete`: every line must have a statement.
 */
export function verifyStatements(items: { name: string; bytes: Uint8Array }[], publicPem: string, lines?: string[], complete = false): ScittResult {
  const problems: ScittResult["problems"] = [];
  const byId = new Map<string, string>();
  if (lines) {
    for (const l of lines) {
      try {
        const id = (JSON.parse(l) as Receipt).id;
        if (typeof id === "string" && !byId.has(id)) byId.set(id, l);
      } catch {
        // bad lines are reported by the JSONL verify, not here
      }
    }
  }
  let kid: Buffer;
  try {
    kid = kidOf(publicPem);
  } catch {
    return { ok: false, count: items.length, problems: [{ id: "key", problem: "scitt_wrong_key", detail: "not a public key PEM" }] };
  }
  const seen = new Set<string>();
  const issuers = new Set<string>();
  for (const it of items) {
    const bad = (problem: ScittProblem, detail?: string, id = it.name) => problems.push({ id, problem, ...(detail ? { detail } : {}) });
    let s: ReturnType<typeof parseSign1>;
    try {
      s = parseSign1(it.bytes);
      if (it.bytes[0] !== 0xd2) throw new Error("COSE: the statement must carry tag 18");
    } catch (e) {
      bad("scitt_bad_cose", (e as Error).message);
      continue;
    }
    const claims = s.protected.get(H.cwt_claims);
    const ct = s.protected.get(H.content_type);
    const k = s.protected.get(H.kid);
    if ([...s.protected.keys()].some((l) => !PROTECTED_LABELS.has(l)) || (claims instanceof Map && [...claims.keys()].some((l) => !CWT_KEYS.has(l)))) {
      bad("scitt_bad_header", "unknown protected header label or CWT claim (crit is not supported)");
      continue;
    }
    if (s.protected.get(H.alg) !== coseAlgFor(publicKeyAlg(publicPem)) || ct !== SCITT_CONTENT_TYPE || !(k instanceof Uint8Array) || !(claims instanceof Map) || typeof claims.get(CWT.iss) !== "string" || typeof claims.get(CWT.sub) !== "string" || s.payload === null || s.unprotected.size !== 0) {
      bad("scitt_bad_header", "needs the key's alg (-8 Ed25519, -7 P-256), content type, kid, CWT claims with iss and sub, an attached payload and an empty unprotected header");
      continue;
    }
    if (!Buffer.from(k).equals(kid)) {
      bad("scitt_wrong_key", "kid is not the sha256 of this public key");
      continue;
    }
    if (!verifySign1(s, publicPem)) {
      bad("scitt_bad_signature");
      continue;
    }
    issuers.add(claims.get(CWT.iss) as string);
    let line: string;
    let r: Receipt;
    try {
      line = new TextDecoder("utf-8", { fatal: true }).decode(s.payload);
      r = parseSigned(line) as Receipt;
      const { sig, ...body } = r;
      if (!verifyWith(publicPem, body, sig, { allowP256: true })) throw new Error("receipt signature does not verify with this key");
    } catch (e) {
      bad("scitt_bad_receipt", (e as Error).message);
      continue;
    }
    const iat = claims.get(CWT.iat);
    const want = seconds(r.ts);
    const iatOk = want === undefined || want < 0 ? iat === undefined : iat === want;
    if (claims.get(CWT.sub) !== r.agent || !iatOk) bad("scitt_claims_mismatch", "sub must be the receipt's agent and iat its ts", r.id);
    if (seen.has(r.id)) bad("scitt_duplicate", undefined, r.id);
    seen.add(r.id);
    if (lines && byId.get(r.id) !== line) bad("scitt_payload_mismatch", byId.has(r.id) ? "the log has another line for this id" : "no line with this id in the log", r.id);
  }
  if (lines && complete) for (const id of byId.keys()) if (!seen.has(id)) problems.push({ id, problem: "scitt_missing" });
  // The log the statements are matched against must itself be intact: signatures and hash chain.
  if (lines) problems.push(...verifyLines(lines, publicPem).problems);
  return { ok: problems.length === 0, count: items.length, issuer: [...issuers], problems };
}

/** Deterministic file name for a statement: log position and receipt id. */
export const statementFile = (s: Statement) => `${String(s.index + 1).padStart(9, "0")}-${s.id.replace(/[^A-Za-z0-9._-]/g, "_")}.cose`;
