// Signed mandates (since 0.20, plan-signed-mandate.md B1). A mandate's `signed_by` names the responsible person;
// this file makes that a signature. The signature sits next to the mandate in `<mandate>.sig.json`, so the mandate
// bytes (and its sha256 in certificates, receipts and builds) do not change. The key must be the one listed for the
// person in the folder's .stet/people.yml.
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { failure, message, said } from "./show";
import { AmbiguousJson, parseSigned } from "./strict-json";
import { policyProblem } from "./anchor";
import { loadConfig } from "./config";
import { keyFingerprint, publicPemOf, sealWith, sha, verifySealed, type SigningKey } from "./keys";
import { parseMandate } from "./mandate";
import { loadPeople, requireOwnKey } from "./people";
import { writeInside } from "./safefs";

export interface MandateSig {
  v: 1;
  type: "stet-mandate-sig";
  mandate_sha256: string;
  signed_by: string; // person:<email>, equal to the mandate's signed_by
  signed_at: string; // ISO time, UTC
  key_sha256: string; // fingerprint of the signing key
  sig: string;
}

export type MandateSigStatus =
  | { status: "signed"; signed_by: string; signed_at: string; key_sha256: string }
  | { status: "unsigned" }
  | { status: "bad"; why: string };

export const mandateSigPath = (mandateFile: string) => resolve(mandateFile) + ".sig.json";

function readMandate(mandateFile: string, given?: Buffer): { bytes: Buffer; signedBy?: string } {
  const abs = resolve(mandateFile);
  if (!given && !existsSync(abs)) throw new Error(`no such mandate file: ${mandateFile}`);
  const bytes = given ?? readFileSync(abs);
  // Since 0.24: the strict parser. A person never signs, and a signature never covers, a mandate with a key twice,
  // an unknown field or a value of the wrong type.
  return { bytes, signedBy: parseMandate(bytes.toString("utf8"), mandateFile).signed_by };
}

/**
 * Since 0.24, for stet mandate verify: why the file is not a mandate Stet accepts (the strict parser's message with
 * the path and the field), or undefined. An unsigned mandate with a typo must not read as "not signed, else fine".
 */
export function mandateFileProblem(mandateFile: string): string | undefined {
  try {
    readMandate(mandateFile);
    return undefined;
  } catch (e) {
    return (e as Error).message;
  }
}

/** The responsible person signs the mandate with the key listed for them in root's .stet/people.yml. */
/** The bytes of a mandate that a person is about to sign, after the strict parser. Show them, then give them to signMandate. */
export const mandateToSign = (mandateFile: string): Buffer => readMandate(mandateFile).bytes;

/** `seen`: the bytes that the person was shown (mandateToSign). Only these are signed. */
export function signMandate(root: string, mandateFile: string, by: string, priv: SigningKey, now = new Date(), seen?: Buffer): { file: string; sig: MandateSig } {
  if (!by.startsWith("person:")) throw new Error("--by must be person:<email>");
  const { bytes, signedBy } = readMandate(mandateFile, seen);
  const same = () => {
    if (seen && !readFileSync(resolve(mandateFile)).equals(seen)) throw new Error(`${mandateFile} changed after it was shown: look at the new text and sign again. Nothing was signed`);
  };
  same();
  if (!signedBy) throw new Error(`${mandateFile} has no signed_by: add "signed_by": "${by}" to the mandate first`);
  if (signedBy.toLowerCase() !== by.toLowerCase()) throw new Error(`the mandate names ${signedBy} as signed_by, not ${by}`);
  const changed = policyProblem(root);
  if (changed) throw failure(changed);
  const people = loadPeople(root);
  if (!people) throw new Error("this folder has no .stet/people.yml: list who may sign first (stet person add <id> --pub <public.pem>)");
  const pub = publicPemOf(priv);
  requireOwnKey(people, by, pub);
  const sig = sealWith(priv, {
    v: 1 as const,
    type: "stet-mandate-sig" as const,
    mandate_sha256: sha(bytes),
    signed_by: signedBy,
    signed_at: now.toISOString().replace(/\.\d{3}Z$/, "Z"),
    key_sha256: keyFingerprint(pub),
  });
  same(); // a device can take a minute
  const file = mandateSigPath(mandateFile);
  // A mandate in the fact folder: no link below the folder. Elsewhere it is the person's own place.
  const top = statSync(root);
  let base = dirname(file);
  for (let d = base; ; d = dirname(d)) {
    const st = statSync(d, { throwIfNoEntry: false }); // by inode: the folder may be written in another way (a link, upper case)
    if (st?.ino === top.ino && st.dev === top.dev) base = d;
    if (d === dirname(d)) break;
  }
  writeInside(base, file, JSON.stringify(sig, null, 2) + "\n");
  return { file, sig };
}

/**
 * The signature state of a mandate, checked against root's .stet/people.yml (or `pubPem`, a key the caller gives).
 * "bad" whenever a signature file exists but does not hold: never treat a broken signature as "unsigned".
 * `bytes`: the mandate bytes the caller already read and will act on (so both use the same content).
 * Never throws: any error reading people.yml, the pin or the files is "bad" (fail closed).
 */
export function mandateSigStatus(root: string, mandateFile: string, pubPem?: string, bytes?: Buffer): MandateSigStatus {
  try {
    return sigStatus(root, mandateFile, pubPem, bytes);
  } catch (e) {
    return { status: "bad", why: (e as Error).message };
  }
}

function sigStatus(root: string, mandateFile: string, pubPem: string | undefined, bytes: Buffer | undefined): MandateSigStatus {
  const p = mandateSigPath(mandateFile);
  if (!existsSync(p)) return { status: "unsigned" };
  let s: Partial<MandateSig>;
  try {
    s = parseSigned(readFileSync(p, "utf8")) as Partial<MandateSig>;
  } catch (e) {
    return { status: "bad", why: `${p}: ${e instanceof AmbiguousJson ? e.message : "not valid JSON"}` };
  }
  if (s.v !== 1 || s.type !== "stet-mandate-sig" || typeof s.signed_by !== "string" || typeof s.mandate_sha256 !== "string" || typeof s.sig !== "string" || typeof s.signed_at !== "string" || typeof s.key_sha256 !== "string")
    return { status: "bad", why: "the signature file has the wrong shape" };
  let m: { bytes: Buffer; signedBy?: string };
  try {
    m = readMandate(mandateFile, bytes);
  } catch (e) {
    return { status: "bad", why: (e as Error).message };
  }
  if (s.mandate_sha256 !== sha(m.bytes)) return { status: "bad", why: "the mandate changed after it was signed" };
  if (!m.signedBy || m.signedBy.toLowerCase() !== s.signed_by.toLowerCase()) return { status: "bad", why: `signed by ${s.signed_by}, but the mandate names ${m.signedBy ?? "nobody"}` };
  // The people file counts only while it matches the pinned policy (as for fact signatures, review M-001).
  const changed = pubPem ? undefined : policyProblem(root);
  if (changed) return { status: "bad", ...said("why", changed) };
  const key = pubPem ?? loadPeople(root)?.get(s.signed_by.toLowerCase());
  if (!key) return { status: "bad", why: `${s.signed_by} is not in .stet/people.yml` };
  if (keyFingerprint(key) !== s.key_sha256) return { status: "bad", why: `signed with another key than the one listed for ${s.signed_by}` };
  if (!verifySealed(key, s)) return { status: "bad", why: "the signature does not verify" };
  return { status: "signed", signed_by: s.signed_by, signed_at: s.signed_at, key_sha256: s.key_sha256 };
}

/**
 * The rule for stet act check and stet gateway: a changed policy and a broken signature always deny; a missing one denies only when
 * .stet/config.yml says mandate.require_signature: true. Returns the deny reason, or undefined when the mandate may be used.
 */
export function mandateSigProblem(root: string, mandateFile: string, bytes?: Buffer): { why: "mandate_bad_signature" | "mandate_unsigned"; detail: string } | undefined {
  const st = mandateSigStatus(root, mandateFile, undefined, bytes);
  if (st.status === "bad") return { why: "mandate_bad_signature", ...said("detail", message(st.why, st)) };
  let required: boolean;
  try {
    // STET_REQUIRE_MANDATE_SIGNATURE=1 (set outside the folder, like STET_POLICY_SHA256) cannot be edited by an agent
    // that writes the folder. The config flag is covered by the policy pin (anchor.ts policyHash).
    required = process.env.STET_REQUIRE_MANDATE_SIGNATURE === "1" || loadConfig(root).mandate.require_signature;
  } catch (e) {
    return { why: "mandate_bad_signature", detail: `cannot read .stet/config.yml: ${(e as Error).message}` };
  }
  if (st.status === "unsigned" && required) return { why: "mandate_unsigned", detail: "mandate.require_signature is on in .stet/config.yml, and the mandate has no signature: the responsible person runs stet mandate sign" };
  // Unsigned and not required: only true while the config is the pinned one (the flag may have been switched off).
  try {
    const changed = policyProblem(root);
    return changed ? { why: "mandate_bad_signature", ...said("detail", changed) } : undefined;
  } catch (e) {
    return { why: "mandate_bad_signature", detail: (e as Error).message };
  }
}

/**
 * For agent init (since 0.20, B2): the signature to put into the certificate request, or undefined when the mandate
 * is not signed. Throws when a signature file exists but does not hold: a request must never carry a broken one.
 */
export function certMandateSignature(root: string, mandateFile: string, mandateSha: string): { signed_at: string; key: string; sig: string } | undefined {
  const st = mandateSigStatus(root, mandateFile);
  if (st.status === "unsigned") return undefined;
  if (st.status === "bad") throw new Error(`the mandate signature (${mandateSigPath(mandateFile)}) does not hold: ${st.why}`);
  const s = parseSigned(readFileSync(mandateSigPath(mandateFile), "utf8")) as MandateSig;
  if (s.mandate_sha256 !== mandateSha) throw new Error("the mandate changed while the request was built");
  const key = loadPeople(root)!.get(s.signed_by.toLowerCase())!;
  return { signed_at: s.signed_at, key: key.trim() + "\n", sig: s.sig };
}
