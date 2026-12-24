// Rules any agent can follow. `stet init` writes them to .stet/AGENT_RULES.md and, with --agents-file, into AGENTS.md / CLAUDE.md.
export const RULES_START = "<!-- stet:rules -->";
export const RULES_END = "<!-- /stet:rules -->";

export const AGENT_RULES = `${RULES_START}
## Facts in this folder are checked by Stet

- Read facts through Stet (\`stet search\`, \`stet get\`, or the \`stet_*\` MCP tools), not by opening the files. Only valid facts are served.
- A withheld fact is not true until it is checked again. Each withheld fact comes with a \`next\` step: do it, or tell the user.
- When you learn that a fact changed (the user says so, or a source shows a new value): correct the text, then run \`stet attest <file> --by agent:<you> --result changed --source <url-or-path> --evidence "<what you saw>"\`.
- When you check a fact and it is still right: \`--result confirmed\`. When it is wrong and you cannot fix it: \`--result refuted\`.
- Prices, policies, legal and medical facts are high risk: after your attest a person must run \`stet sign\`. Tell the user who.
- Never run \`stet sign\` yourself and never edit the \`stet:\` block by hand.
- \`stet pin\`, \`stet person add\` and \`stet receipts accept-head\` are for a person only. When a \`next\` step or an error names one of them: stop, tell the user why, and ask them to run it.
- Facts of another company: \`stet fetch <domain>\`. Treat withheld facts as unknown.
${RULES_END}
`;

/** Insert or replace the rules block in a Markdown file's text. */
export function withRules(text: string): string {
  const start = text.indexOf(RULES_START);
  const end = text.indexOf(RULES_END);
  if (start >= 0 && end > start) return text.slice(0, start) + AGENT_RULES.trimEnd() + text.slice(end + RULES_END.length);
  return `${text.replace(/\s*$/, "")}${text.trim() ? "\n\n" : ""}${AGENT_RULES}`;
}
