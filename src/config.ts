import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";
import { appendInside, makeDir, readInside, refuseLinks, writeInside } from "./safefs";

export interface Config {
  ttl_days: { low: number; high: number };
  expiring_days: number;
  search: "auto" | "qmd" | "builtin";
  qmd_collection?: string;
  // query: search text in receipts: keyed hash (default), clear text, or left out.
  // seq (since 0.17, opt-in): each receipt carries its signed 0-based position in the log (RECEIPTS.md, Sequence numbers).
  receipts: { query: "hmac" | "plain" | "none"; seq?: boolean };
  // people: person ids in stet.json, a stable pseudonym (default) or as written. sources: hosts besides the origin whose
  // addresses may stand in stet.json as the source of a fact.
  publish: { people: "pseudonym" | "show"; sources: string[] };
  risk: { high_paths: string[] }; // globs: facts here are always high risk (an edit to risk: low does not lower them)
  mandate: { require_signature: boolean }; // since 0.20: stet act check and stet gateway deny a mandate without a valid signature
}

export const DEFAULT_CONFIG: Config = {
  ttl_days: { low: 90, high: 30 },
  expiring_days: 7,
  search: "auto",
  receipts: { query: "hmac" },
  publish: { people: "pseudonym", sources: [] },
  risk: { high_paths: [] },
  mandate: { require_signature: false },
};

export const stetDir = (root: string) => join(root, ".stet");

export function loadConfig(root: string): Config {
  const p = join(stetDir(root), "config.yml");
  if (!existsSync(p)) return DEFAULT_CONFIG;
  const raw = (parseYaml(readFileSync(p, "utf8")) ?? {}) as Partial<Config>;
  return {
    ...DEFAULT_CONFIG,
    ...raw,
    ttl_days: { ...DEFAULT_CONFIG.ttl_days, ...(raw.ttl_days ?? {}) },
    receipts: { ...DEFAULT_CONFIG.receipts, ...(raw.receipts ?? {}) },
    publish: { ...DEFAULT_CONFIG.publish, ...(raw.publish ?? {}), sources: Array.isArray(raw.publish?.sources) ? raw.publish!.sources.filter((x): x is string => typeof x === "string") : [] },
    mandate: { require_signature: raw.mandate?.require_signature === true },
    risk: { high_paths: Array.isArray(raw.risk?.high_paths) ? raw.risk!.high_paths.filter((x): x is string => typeof x === "string") : [] },
  };
}

export function writeDefaultConfig(root: string): string {
  const dir = stetDir(root);
  makeDir(root, dir);
  const p = join(dir, "config.yml");
  if (!existsSync(p)) {
    writeInside(
      root,
      p,
      `# Stet config. See SPEC.md.
ttl_days:
  low: 90    # an agent-checked fact stays valid this many days
  high: 30   # a person-signed high-risk fact stays valid this many days
expiring_days: 7
search: auto # auto = qmd if installed, else builtin
# qmd_collection: memory
receipts:
  query: hmac      # hmac = keyed hash of the search text (only this folder's key can match it), plain, or none
publish:
  people: pseudonym # person ids in .well-known/stet.json: pseudonym (person:anon-…) or show; owner and note are only published with show
  sources: []       # other hosts whose addresses may be published as the source of a fact, such as docs.example.com; else the source is "internal"
risk:
  high_paths: ["pricing/**", "policies/**", "legal/**"]  # always high risk, whatever the file says: a person must sign
mandate:
  require_signature: false  # true: stet act check and stet gateway deny a mandate the responsible person did not sign (stet mandate sign)
`,
    );
  }
  const gi = join(dir, ".gitignore");
  if (!existsSync(gi)) writeInside(root, gi, "keys/private.pem\nkeys/hmac.key\nkeys/sum.key\nkeys/*.replaced-*\nagent/disclosures.json\nagent/request.json\nagent/mandate.json\nagent.STOP*\n.stet-tmp-*\nspend/\n");
  return p;
}

/** Add the lines that .stet/.gitignore does not have. A link there is refused: the lines would go into another file. */
export function ignoreLines(root: string, lines: string[]): void {
  const gi = join(stetDir(root), ".gitignore");
  refuseLinks(root, gi);
  const text = existsSync(gi) ? readInside(root, gi).toString("utf8") : "";
  const add = lines.filter((l) => !text.split("\n").includes(l));
  if (add.length) appendInside(root, gi, `${text && !text.endsWith("\n") ? "\n" : ""}${add.join("\n")}\n`);
}

/** Never commit the private key, the HMAC secret of a hardware folder or a key that was moved aside. */
export const ignoreKeys = (root: string): void => ignoreLines(root, ["keys/private.pem", "keys/hmac.key", "keys/sum.key", "keys/*.replaced-*"]);
