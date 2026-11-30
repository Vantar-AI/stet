# Stet v0.1 build plan (30.11.2026, rope=2)

PRD: ~/Business/VantarGroup/Projects/Stet/2026-11-30_PRD_Stet-Audit-Layer_v2.md
Core idea: Let's Encrypt for company facts. Every fact file carries a certificate (source, checked_by, checked_on, expires, risk). Agents renew low-risk facts, people sign high-risk facts, agents only read valid facts, every read leaves a signed receipt.

## Design rules
- **AI agent first.** JSON output when stdout is not a TTY or with `--json`. Stable exit codes (0 ok, 1 findings, 2 usage). Every finding has `code`, `file`, `message`, `fix` (exact command to run).
- **Deterministic core, agent judgment outside.** Stet never calls an LLM. `stet renew` hands a queue to the calling agent; the agent checks the source and calls `stet attest`. No API key needed.
- **Light install.** Deps: `yaml`, `@modelcontextprotocol/sdk`, `zod`. qmd is optional: used through its CLI (`qmd search --json`) when installed; built-in text search otherwise. (qmd SDK needs native better-sqlite3, failed to build here, too heavy for `npx`.)
- **Read-only by default.** Only `init`, `attest`, `sign` and receipts write.
- Bun + TypeScript like qmd. MIT. Clean-room code.

## Layout
```
src/cli.ts        args, output (json/table), exit codes
src/spec.ts       certificate type, parse + validate, validity rule
src/scan.ts       walk folder, read frontmatter + body
src/check.ts      rules -> findings
src/attest.ts     write certificate (agent attest, human sign) keeping other frontmatter
src/receipts.ts   ed25519 keys in .stet/, signed JSONL receipts, verify
src/search.ts     qmd adapter + fallback
src/mcp.ts        MCP server (stdio)
src/config.ts     .stet/config.yml (ttl per risk, expiring window)
SPEC.md README.md AGENTS.md skills/stet/SKILL.md LICENSE
test/*.test.ts
```

## Certificate (frontmatter `stet:` block)
status checked|unconfirmed|pending_sign · source · checked_by agent:<id>|person:<email> · checked_on · expires · risk low|high · owner (high) · subject + value (optional, for conflicts) · superseded_by (optional) · note

## Rules (check)
NO_CERT (info) · EXPIRED (error) · EXPIRING (warn, 7 days) · NO_SOURCE (error) · UNCONFIRMED (warn) · NEEDS_SIGN (error: high risk not signed by a person) · CONFLICT (error: same subject, different value, both valid) · SUPERSEDED_TARGET_MISSING (error) · STALE_MARKER (warn: body says SUPERSEDED/OUTDATED/DEPRECATED but cert is valid)

## Commands
init · check [--stats] [--strict] · renew (queue for agent) · attest <file> --by agent:x --result confirmed|changed|refuted --evidence · sign <file> --by person:x · get <file> · search <q> · receipts [verify] · mcp

## MCP tools
stet_search, stet_get (verified-only default, annotate mode), stet_check, stet_renew_queue, stet_attest, stet_receipts. Each read writes a signed receipt.

## Tasks
- [x] spec + scan + check + tests
- [x] attest / sign + tests
- [x] receipts + verify + tests
- [x] search (qmd + fallback), get
- [x] mcp server + smoke test
- [x] docs: SPEC, README, AGENTS, skill
- [x] proof run on ~/.claude memory (read-only, --stats): 1,088 files, 0 certified, 31 BAD_FRONTMATTER, 10 stale-marked
