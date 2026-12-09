// Operator side of attested inference (since 0.15): fetch a provider's attestation document over HTTPS with the
// inference binding as the nonce (stet agent attest-inference --fetch). Not part of the verifying core: the issuer
// never fetches, it checks the document in the request (inference.ts). Format: INFERENCE.md, Fetch.
//
// The request: POST <https url>, body {"Nonce": base64(32-byte binding)}, header Authorization: Bearer <token> when
// STET_INFERENCE_TOKEN is set (env only, never a flag, never printed), plus the operator's --header values.
// The answer: {"AttestationDoc": base64(document)}. The document is checked by the adapter afterwards.
import { assertPublicHost } from "./evidence";
import { parseStrictJson } from "./strict-json";

export const FETCH_TIMEOUT_MS = 60_000;
export const MAX_EXTRA_HEADERS = 16;
/** Headers the operator cannot set: the token goes only through STET_INFERENCE_TOKEN, the rest is set by Stet or fetch. */
const RESERVED_HEADERS = ["authorization", "proxy-authorization", "cookie", "host", "content-type", "content-length", "transfer-encoding", "connection", "accept"];
const TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;

/** Parse one --header "Name: value". Throws with the fix. */
export function parseHeader(h: string): [string, string] {
  const i = h.indexOf(":");
  if (i < 1) throw new Error(`--header must be "Name: value", got ${JSON.stringify(h.slice(0, 80))}`);
  const name = h.slice(0, i).trim();
  const value = h.slice(i + 1).trim();
  if (!TOKEN_RE.test(name)) throw new Error(`--header name ${JSON.stringify(name.slice(0, 80))} is not a valid header name`);
  if (RESERVED_HEADERS.includes(name.toLowerCase())) throw new Error(`--header ${name} is not allowed${name.toLowerCase() === "authorization" ? ": put the token into STET_INFERENCE_TOKEN" : ""}`);
  if (!/^[\x20-\x7e\t]*$/.test(value) || value.length > 1024) throw new Error(`--header ${name}: the value must be printable ASCII, at most 1024 characters`);
  return [name, value];
}

export interface FetchInferenceOptions {
  url: string;
  binding: Buffer; // the 32-byte inference binding, sent as the nonce
  maxDocumentBytes: number; // the adapter's limit
  token?: string; // from STET_INFERENCE_TOKEN
  headers?: string[]; // "Name: value"
  timeoutMs?: number;
  /** Tests only: replaces the public-host check and fetch. */
  checkHost?: (host: string, signal: AbortSignal) => Promise<void>;
  fetchImpl?: typeof fetch;
}

/**
 * POST the binding to the provider's attestation endpoint and return the decoded document. https only, public host
 * only (no private or local address), no redirects, a timeout, and the size cap applied while reading. Error
 * messages never contain the token.
 */
export async function fetchInferenceDocument(o: FetchInferenceOptions): Promise<Buffer> {
  if (!Buffer.isBuffer(o.binding) || o.binding.length !== 32) throw new Error("the binding must be 32 bytes");
  let url: URL;
  try {
    url = new URL(o.url);
  } catch {
    throw new Error(`--fetch ${JSON.stringify(o.url.slice(0, 200))} is not a URL`);
  }
  if (url.protocol !== "https:") throw new Error("--fetch must be an https:// URL");
  if (url.username || url.password) throw new Error("--fetch must not carry a user name or password: put the token into STET_INFERENCE_TOKEN");
  if (url.hash) throw new Error("--fetch must not have a #fragment");
  const headers: Record<string, string> = { "content-type": "application/json", accept: "application/json" };
  const extra = o.headers ?? [];
  if (extra.length > MAX_EXTRA_HEADERS) throw new Error(`at most ${MAX_EXTRA_HEADERS} --header values`);
  const seen = new Set<string>();
  for (const h of extra) {
    const [name, value] = parseHeader(h);
    if (seen.has(name.toLowerCase())) throw new Error(`--header ${name} is given twice`);
    seen.add(name.toLowerCase());
    headers[name] = value;
  }
  if (o.token !== undefined) {
    if (!/^[\x21-\x7e]+$/.test(o.token)) throw new Error("STET_INFERENCE_TOKEN must be printable ASCII without spaces");
    headers.authorization = `Bearer ${o.token}`;
  }
  const overall = AbortSignal.timeout(o.timeoutMs ?? FETCH_TIMEOUT_MS);
  const where = `${url.origin}${url.pathname}`; // for messages: no query (it may carry a key), never the headers
  await (o.checkHost ?? assertPublicHost)(url.hostname, overall);
  let res: Response;
  try {
    res = await (o.fetchImpl ?? fetch)(url.toString(), { method: "POST", headers, body: JSON.stringify({ Nonce: o.binding.toString("base64") }), redirect: "error", signal: overall });
  } catch (e) {
    throw new Error(`cannot reach ${where} (${["TimeoutError", "AbortError"].includes((e as Error).name) ? "timeout" : e instanceof TypeError ? "connection error or redirect (redirects are not followed)" : `${(e as Error).message.slice(0, 200)}; redirects are not followed`})`); // a TypeError can quote a header value
  }
  // The answer is JSON with the document in base64: 4 characters per 3 bytes, plus a little for the JSON around it.
  const maxBody = Math.ceil(o.maxDocumentBytes / 3) * 4 + 4096;
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`POST ${where}: HTTP ${res.status}`);
  }
  const declared = Number(res.headers.get("content-length") ?? "NaN");
  if (Number.isFinite(declared) && declared > maxBody) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`${where} answers with ${declared} bytes: the adapter takes at most ${o.maxDocumentBytes} bytes of document`);
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = res.body?.getReader();
  if (!reader) throw new Error(`${where} sent no body`);
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBody) {
        await reader.cancel().catch(() => {});
        throw new Error(`${where} sent more than ${maxBody} bytes: the adapter takes at most ${o.maxDocumentBytes} bytes of document`);
      }
      chunks.push(value);
    }
  } catch (e) {
    if ((e as Error).message.includes("adapter takes at most")) throw e;
    throw new Error(`cannot read the answer of ${where} (timeout or connection error)`);
  }
  let body: unknown;
  try {
    body = parseStrictJson(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
  } catch (e) {
    throw new Error(`${where} did not answer with strict JSON: ${(e as Error).message.slice(0, 200)}`);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error(`${where} must answer with a JSON object`);
  const keys = Object.keys(body);
  if (keys.length !== 1 || keys[0] !== "AttestationDoc") throw new Error(`${where} must answer with exactly {"AttestationDoc": <base64>}, got the fields ${keys.slice(0, 8).join(", ")}`);
  const b64 = (body as { AttestationDoc: unknown }).AttestationDoc;
  if (typeof b64 !== "string" || !b64 || Buffer.from(b64, "base64").toString("base64") !== b64) throw new Error(`${where}: AttestationDoc must be canonical base64`);
  const doc = Buffer.from(b64, "base64");
  if (doc.length > o.maxDocumentBytes) throw new Error(`the document is ${doc.length} bytes: the adapter takes at most ${o.maxDocumentBytes}`);
  return doc;
}
