// The title and the schema.org data (`jsonld:`) of a fact. They stand in the frontmatter, outside the text hash, and
// `stet publish` puts them on the web page. Since 0.24 attest and sign store a hash of them, and a person's key signs
// it, so they go out only as they were checked. An older Stet ignores both fields: the certificate itself is the same.
import { command, RENAME_FIRST, shellFile, shellWord } from "./show";
import type { KeyObject } from "node:crypto";
import { canonical, sha, signWith, verifyWith } from "./keys";
import { loadPeople } from "./people";
import type { FactFile } from "./scan";
import type { Certificate } from "./spec";
import { rootOf } from "./validity";

export interface FactMeta {
  title?: string;
  jsonld?: Record<string, unknown>;
}

/** What publish would show, or undefined when the fact has neither. As JSON: the hash covers what a reader gets. */
export function factMeta(frontmatter: Record<string, unknown>): FactMeta | undefined {
  const { title, jsonld } = frontmatter;
  const m: FactMeta = {
    ...(typeof title === "string" ? { title } : {}),
    ...(jsonld && typeof jsonld === "object" && !Array.isArray(jsonld) ? { jsonld: jsonld as Record<string, unknown> } : {}),
  };
  return Object.keys(m).length ? (JSON.parse(JSON.stringify(m)) as FactMeta) : undefined;
}

export const metaHash = (m: FactMeta | undefined): string | undefined => (m ? sha(canonical(m)) : undefined);

// With the main signature inside, it belongs to this fact and this check only.
const payload = (file: string, c: Pick<Certificate, "meta_sha256" | "signature">) => ({ v: 1, type: "stet-sign-meta", file, meta_sha256: c.meta_sha256, signature: c.signature });

export const metaSignature = (key: KeyObject, file: string, c: Pick<Certificate, "meta_sha256" | "signature">): string | undefined => (c.meta_sha256 ? signWith(key, payload(file, c)) : undefined);

export interface MetaNote {
  file: string;
  published: boolean; // false: the fact goes out without title and jsonld
  why: string;
  next: string;
}

/** The title and data of a valid fact as they may go out, and a note when a person must know something. */
export function checkedMeta(f: FactFile): { meta: FactMeta; note?: MetaNote } {
  const m = factMeta(f.frontmatter);
  const c = f.cert;
  if (!m || !c) return { meta: {} };
  const high = c.risk === "high";
  const signer = c.checked_by?.startsWith("person:") ? c.checked_by : "";
  const file = shellFile(f.path, high ? [signer] : []);
  const by = signer ? shellWord(signer, "person", [f.path]) : "person:<email>";
  const next = !file ? RENAME_FIRST : high ? command(`stet sign ${file} --by ${by} --key <private.pem>`).exact() : command(`stet attest ${file} --by agent:<you> --result confirmed --evidence "<what you checked>"`).exact();
  const no = (why: string) => ({ meta: {}, note: { file: f.path, published: false, why, next } });
  if (c.meta_sha256 === undefined) {
    const why = "checked before 0.24, or its title or jsonld is new: nobody checked them with the text";
    return high ? no(why) : { meta: m, note: { file: f.path, published: true, why, next } };
  }
  if (c.meta_sha256 !== metaHash(m)) return no("title or jsonld was changed after the check");
  const root = rootOf(f);
  const people = high && root ? loadPeople(root) : null;
  if (people) {
    const key = people.get(String(c.checked_by).toLowerCase());
    if (!key || !verifyWith(key, payload(f.path, c), c.meta_signature)) return no("title and jsonld are not signed by the person who signed the fact");
  }
  return { meta: m };
}
