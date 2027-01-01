// Writes llm/commands.md from the help text of the CLI, and the version line of llm/index.md from package.json.
// Also the address of the pages, LLM_URL, in every file that links them.
// Run it after each change of the help and after each version bump: bun scripts/make-llm-commands.ts
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const REPO = resolve(import.meta.dir, "..");

/** A person decides these. An LLM names the command and waits (llm/index.md has the same list, test/llm-docs.test.ts). */
export const PERSON_ONLY: [string, string][] = [
  ["stet sign", "a person confirms a high-risk fact with their own key"],
  ["stet person add", "decides who may sign"],
  ["stet person replace", "a new key for the same person; what the old one signed stays valid"],
  ["stet person leave", "a person signs nothing new"],
  ["stet person revoke", "a stolen key stops at once"],
  ["stet person lock", "a password for the key of a person"],
  ["stet pin", "accepts the list of signers and the risk rules after a review"],
  ["stet mandate sign", "the responsible person signs what the agent may do"],
  ["stet payee add", "a person signs who may be paid. An agent may only block a payee: stet payee block"],
  ["stet payee remove", "takes a payee, or a block, off the list"],
  ["stet payee sign", "signs the blocks into the list, or gives it a new end"],
  ["stet answers sign", "a person stands behind an answer about the agent"],
  ["stet page publish", "puts a certificate and answers on a public page"],
  ["stet page withdraw", "takes the page of an agent off"],
  ["stet page search", "the public search may name the agent"],
  ["stet page share", "opens closed fields for one receiver"],
  ["stet page unshare", "ends a private link"],
  ["stet act approve", "a person allows one call"],
  ["stet act resume", "lets a stopped agent run again"],
  ["stet receipts accept-head", "accepts a log that lost lines"],
  ["stet agent forget-registry", "drops what this machine knows about a registry"],
  ["stet evidence sign", "a tester signs what the tester measured"],
  ["stet issuer", "every command of an issuer: the keys and the certificates of others"],
];

/** The pages describe one version (llm/index.md), so the marks of the help that say since when are left out: "(0.24)", "(0.24, http)", "since 0.24". */
export const withoutSince = (help: string) =>
  help
    .replace(/ ?\(0\.\d+\)(?=:|$)/gm, "")
    .replace(/\(0\.\d+\) ?/g, "")
    .replace(/\(0\.\d+, /g, "(")
    .replace(/, 0\.\d+\)/g, ")")
    .replace(/ since 0\.\d+|since 0\.\d+: /g, "");

export async function commandsMd(): Promise<string> {
  const p = Bun.spawn([process.execPath, join(REPO, "src/cli.ts"), "help"], { stdout: "pipe", stderr: "pipe" });
  const help = await new Response(p.stdout).text();
  if ((await p.exited) !== 0) throw new Error("stet help failed");
  const groups = withoutSince(help).trimEnd().split("\n\n").slice(1); // the first line is the version
  const section = (g: string) => {
    const [head, ...rest] = g.split("\n") as [string, ...string[]];
    if (head.startsWith("Usage:")) return ""; // its line stands above
    const own = !head.startsWith(" ") && !head.startsWith("Common:");
    return `## ${own ? head.replace(/:$/, "") : head.startsWith("Common:") ? "Flags for all commands, and exit codes" : "Facts, receipts and people"}\n\n\`\`\`text\n${(own ? rest : [head, ...rest]).join("\n")}\n\`\`\`\n`;
  };
  return `# Stet: all commands and flags

What it is for: look up the exact form of a command. This file is made from \`stet help\` by \`scripts/make-llm-commands.ts\`. Do not edit it.

Form: \`stet <command> [options]\`. In a pipe, or with \`--json\`, the answer is JSON. \`stet help\` prints this list for the version that is installed.

**For a person only.** An LLM must not run these for the person. Name the command, say why, and wait.

| Command | What the person decides |
|---|---|
${PERSON_ONLY.map(([c, why]) => `| \`${c}\` | ${why} |`).join("\n")}

${groups.map(section).filter(Boolean).join("\n")}`;
}

/** Where the site serves llm/. vantar.xyz redirects to www, so the links name www. Change it here and run this script. */
export const LLM_URL = "https://www.vantar.xyz/stet/llm/";
export const LINKING = ["llm/index.md", "skills/stet/SKILL.md"];
export const withLinks = (text: string) => text.replace(/https:\/\/[a-z.]+(?:\/[a-z-]+)*\/llm\/(?=[a-z0-9.-]+\.md)/g, LLM_URL);

export const withVersion = (index: string, version: string) => index.replace(/^Version: .*$/m, `Version: ${version}`);

if (import.meta.main) {
  writeFileSync(join(REPO, "llm/commands.md"), await commandsMd());
  const index = join(REPO, "llm/index.md");
  const { version } = JSON.parse(readFileSync(join(REPO, "package.json"), "utf8")) as { version: string };
  writeFileSync(index, withVersion(readFileSync(index, "utf8"), version));
  for (const f of LINKING) writeFileSync(join(REPO, f), withLinks(readFileSync(join(REPO, f), "utf8")));
  console.log(`llm/commands.md and the version of llm/index.md: ${version}`);
}
