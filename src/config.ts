import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";

export interface Config {
  ttl_days: { low: number; high: number };
  expiring_days: number;
  search: "auto" | "qmd" | "builtin";
  qmd_collection?: string;
  // query: search text in receipts: keyed hash (default), clear text, or left out.
  // seq (since 0.17, opt-in): each receipt carries its signed 0-based position in the log (RECEIPTS.md, Sequence numbers).
  receipts: { query: "hmac" | "plain" | "none"; seq?: boolean };
  publish: { people: "pseudonym" | "show" }; // person ids in stet.json: stable pseudonym (default) or as written
  risk: { high_paths: string[] }; // globs: facts here are always high risk (an edit to risk: low does not lower them)
  mandate: { require_signature: boolean }; // since 0.20: stet act check and stet gateway deny a mandate without a valid signature
}

export const DEFAULT_CONFIG: Config = {
  ttl_days: { low: 90, high: 30 },
  expiring_days: 7,
  search: "auto",
  receipts: { query: "hmac" },
  publish: { people: "pseudonym" },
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
    publish: { ...DEFAULT_CONFIG.publish, ...(raw.publish ?? {}) },
    mandate: { require_signature: raw.mandate?.require_signature === true },
    risk: { high_paths: Array.isArray(raw.risk?.high_paths) ? raw.risk!.high_paths.filter((x): x is string => typeof x === "string") : [] },
  };
}

export function writeDefaultConfig(root: string): string {
  const dir = stetDir(root);
  mkdirSync(dir, { recursive: true });
  const p = join(dir, "config.yml");
  if (!existsSync(p)) {
    writeFileSync(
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
risk:
  high_paths: ["pricing/**", "policies/**", "legal/**"]  # always high risk, whatever the file says: a person must sign
mandate:
  require_signature: false  # true: stet act check and stet gateway deny a mandate the responsible person did not sign (stet mandate sign)
`,
    );
  }
  const gi = join(dir, ".gitignore");
  if (!existsSync(gi)) writeFileSync(gi, "keys/private.pem\nkeys/hmac.key\nkeys/*.replaced-*\nagent/disclosures.json\n");
  return p;
}
