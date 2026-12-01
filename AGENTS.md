# Agent guide for Stet

## Using Stet on a fact folder
- Read facts through `stet search` / `stet get` (or the `stet_*` MCP tools), not by opening files. Default mode `verified` serves only valid facts and lists withheld ones with the reason.
- Never present a withheld or invalid fact as true. Say it is unverified, or re-check it.
- To re-check: open the `source`, compare, fix the text if it changed, then `stet attest <file> --by agent:<you> --result confirmed|changed|refuted --evidence "<what you checked>"`. Evidence must describe what you actually looked at.
- High-risk facts (prices, policies, legal, medical, anything a customer acts on) stay `pending_sign` after your attest. Tell the user who must run `stet sign`.
- Never edit the `stet:` block by hand and never run `stet sign` as an agent.
- Output is JSON when piped. Each finding has a `fix` with the next command.
- For another company's facts (prices, terms, hours), use `stet fetch <domain>` or the `stet_fetch` MCP tool instead of guessing or scraping. Treat withheld facts as unknown.
- If you act under a mandate (a written permission), pass `--mandate <id|uri|file>` or set `STET_MANDATE`, so every receipt records it.

## Working on this repo
- Bun + TypeScript. `bun test`, `bunx tsc --noEmit`.
- Core never calls an LLM. Only `stet fetch` uses the network. Keep it deterministic.
- Dependencies: `yaml`, `@modelcontextprotocol/sdk`, `zod`. Ask before adding more. qmd is used through its CLI only.
- Read-only by default: only `init`, `attest`, `sign`, `publish` and receipts write.
- Spec changes go to SPEC.md (certificates, public facts) or RECEIPTS.md (receipts) first. Receipt changes need new test vectors: `bun scripts/make-receipt-vectors.ts`.
