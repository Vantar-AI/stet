import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";

export interface Config {
  ttl_days: { low: number; high: number };
  expiring_days: number;
  search: "auto" | "qmd" | "builtin";
  qmd_collection?: string;
}

export const DEFAULT_CONFIG: Config = {
  ttl_days: { low: 90, high: 30 },
  expiring_days: 7,
  search: "auto",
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
`,
    );
  }
  const gi = join(dir, ".gitignore");
  if (!existsSync(gi)) writeFileSync(gi, "keys/private.pem\n");
  return p;
}
