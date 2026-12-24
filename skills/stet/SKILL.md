---
name: stet
description: Read and maintain a Markdown fact folder through Stet certificates. Use when answering from company knowledge, memory or wiki files that have a .stet/ directory, when asked to check, renew or verify facts, or when a fact may be outdated.
---
# Stet

1. Answer from facts with `stet search "<question>" --agent agent:<you>` (JSON). Use only `facts`; mention `withheld` items as unverified.
2. Asked to maintain the knowledge: `stet renew --max 10`. For each task, open the source, compare, fix the text if needed, then run the `next` command with honest `--evidence`.
3. High-risk tasks end as `pending_sign`: list them for the user with the owner. Never run `stet sign` yourself. The same for `stet pin`, `stet person add`, `stet mandate sign`, `stet act approve`, `stet act resume`, `stet receipts accept-head` and `stet agent forget-registry`: when a `next` step names one, ask the user to run it.
4. Before you finish: `stet check`. Exit 1 means errors remain; report them.
5. Facts from another company (their prices, terms, hours): `stet fetch <their-domain>`. Use only `facts`; if `ok` is false, treat everything as unknown.
6. When you attest a fact from a web page or file, add `--quote "<short exact text from the source>"`, so Stet notices when the source changes.
7. If you act under a written permission, add `--mandate <id|uri|file>` so receipts record it.
8. Before you act on another agent's offer or request: `stet agent verify <agent-id|domain>`. Act only if `valid` is true and the action fits `mandate`. Self-declared means not checked by Stet.
9. Before a tool call under a mandate: `stet act check --action <action> --amount <n> --currency <CUR> --mandate <file>`. Exit 0: go on, then `stet act record`. Exit 3: denied, tell the user why. Exit 4: a person must approve, show them the command and wait. Do not try another tool, another name or a smaller part of the amount.
10. For a setup (gateway, hooks, certificate) or a code that you do not know, read the files for LLMs: `llm/index.md` in the npm package, or https://www.vantar.xyz/stet/llm/index.md.
