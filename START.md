# Start here

This page is for people and for AI agents. It tells you which part of Stet you need, the exact commands, and what each one returns. An LLM that sets up Stet alone starts with [llm/index.md](llm/index.md): one short file for each task, and each command block in them runs in a test of this repository.

The checks never call an LLM. Only `stet behave run` (an optional behaviour test) sends prompts, to the agent or model endpoint you name. Stet is a command-line tool with stable exit codes and JSON output, so an agent can run it and read the result.

## Install

Node 20 or newer.

```bash
npm i -g @stetdev/stet      # then the command is `stet`
npx @stetdev/stet@latest check     # or run it without installing (@latest: npx may reuse an old copy)
```

**Output.** JSON when the output goes to a pipe or a file, or with `--json`. Text in a terminal.

**Exit codes.**

| Code | Meaning |
|---|---|
| 0 | ok (for `act check`: allow) |
| 1 | the check found problems (for `agent verify`: not a valid Stet Certified agent, or self-declared) |
| 2 | bad input or usage: nothing was checked, so never read it as a yes |
| 3 | `act check`: deny |
| 4 | `act check`: ask (a person must approve) |

## Pick your path

| You want to | Path |
|---|---|
| Keep the facts your agents read true (prices, policies, how-tos) | [1. Facts](#1-facts-your-agents-read) |
| Let agents read those facts over MCP (Claude Code, Cursor, Codex) | [2. MCP](#2-agents-read-through-mcp) |
| Stop an agent from doing what it is not allowed to do | [3. Guard tool calls](#3-guard-every-tool-call) |
| Check another company's agent before you trust it | [4. Verify an agent](#4-verify-another-agent) |
| Give your agent a certificate others can check | [5. Certificate](#5-a-certificate-for-your-agent) |
| Understand a code or a denial, and repair it | [llm/errors.md](llm/errors.md) |
| Update from 0.31 | [llm/upgrade-0.32.md](llm/upgrade-0.32.md) |
| Update from 0.30 | [llm/upgrade-0.31.md](llm/upgrade-0.31.md) |
| Update from 0.29 | [llm/upgrade-0.30.md](llm/upgrade-0.30.md), then the page above |
| Update from 0.28 | [llm/upgrade-0.29.md](llm/upgrade-0.29.md), then the pages above |
| Update from 0.27 | [llm/upgrade-0.28.md](llm/upgrade-0.28.md), then the pages above |
| Update from 0.26 | [llm/upgrade-0.27.md](llm/upgrade-0.27.md), then the pages above |
| Update from 0.24 (0.25 was not published) | [llm/upgrade-0.25.md](llm/upgrade-0.25.md), [llm/upgrade-0.26.md](llm/upgrade-0.26.md), then the pages above |
| Update from 0.23 | [llm/upgrade-0.24.md](llm/upgrade-0.24.md), then the pages above |

**Only a person** runs these: `stet sign`, `stet person add`, `stet pin`, `stet mandate sign`, `stet act approve`, `stet act resume`, `stet receipts accept-head`, `stet agent forget-registry`, `stet evidence sign` and all `stet issuer` commands. An agent shows the command, says why, and waits.

## 1. Facts your agents read

A fact is any Markdown file. Stet adds a certificate to its frontmatter: the source, who checked it, when, and until when.

```bash
cd my-facts                     # a folder of Markdown files
stet init                       # creates .stet/ (config, signing key, agent rules)
stet renew                      # the work queue: what to re-check, and the exact next command
```

`stet renew` returns `total`, `remaining` (tasks after the first `--max`, default 20) and tasks like this:

```json
{ "file": "pricing/pro-plan.md", "why": "no_cert", "risk": "low",
  "next": "Open the source and compare it with pricing/pro-plan.md. Fix the text if it changed. Then run: stet attest pricing/pro-plan.md --by agent:<you> --result confirmed|changed|refuted --evidence \"<what you checked>\" --source <url-or-file>" }
```

The agent opens the source, compares, and records what it found:

```bash
stet attest pricing/pro-plan.md --by agent:claude --result confirmed \
  --source https://example.com/pricing --evidence "matches the pricing page"
```

Result: the file now has a certificate, valid for 90 days (`"status": "checked", "expires": "2027-03-14"`).

High-risk facts (prices, policies, legal) need a person as well. `stet init` makes `pricing/**`, `policies/**` and `legal/**` high risk (`risk.high_paths` in `.stet/config.yml`); for other files add `--risk high --owner person@example.com` to `attest`. The fact then waits as `pending_sign` until that person signs with their own key:

```bash
stet person keygen --out ~/.stet-person                     # once per person, outside the fact folder
stet person add person:anna@example.com --pub ~/.stet-person/person.pub.pem   # commit .stet/people.yml through a reviewed PR
stet sign pricing/pro-plan.md --by person:anna@example.com --key ~/.stet-person/person.pem
```

`stet person keygen` asks for a new password of 12 characters or more, two times. With a shorter one nothing is written: run it again. `stet sign` asks for the same password each time. Other ways to keep the key: [llm/keys.md](llm/keys.md).

Without `.stet/people.yml`, `stet sign` refuses (exit 2, `NEEDS_PEOPLE`): any name could be typed. `--unkeyed` signs anyway, and `stet check` then warns `UNKEYED_SIGN`.

Conflicts: two valid facts with the same `subject` and different `value` are a `CONFLICT`. Set both on `attest` with `--subject office-hours --value "9-17"`; they are stored in the `stet:` block.

Then:

```bash
stet check                      # what cannot be trusted right now; exit 1 on errors
stet search "pro plan price"    # only valid facts; withheld ones are listed with the reason
stet receipts verify            # every attest, sign and read left a signed receipt: {"ok": true, "count": 3}
```

Run `stet renew` on a schedule and `stet check --strict` in CI. Each finding from `stet check` carries the command that fixes it (`fix`).

## 2. Agents read through MCP

Add this to the MCP config of Claude Code, Cursor or Codex:

```json
{ "mcpServers": { "stet": { "command": "npx", "args": ["-y", "@stetdev/stet@latest", "mcp", "--root", "/path/to/my-facts"] } } }
```

Tools: `stet_search`, `stet_get`, `stet_check`, `stet_renew_queue`, `stet_attest`, `stet_receipts`, `stet_fetch`, `stet_deal_offer`, `stet_deal_accept`, `stet_deal_verify`, `stet_agent_verify`.

Rules for the agent (also in `.stet/AGENT_RULES.md` after `stet init`, and in [AGENTS.md](AGENTS.md)):

- Read facts only through `stet_search` and `stet_get`. A withheld fact is not true. Do not use it.
- If a fact you need is withheld or expired: open its source, compare, fix the text, then call `stet_attest` with honest evidence.
- High-risk facts stay `pending_sign` after your attest. Tell the user who must sign.

## 3. Guard every tool call

A **mandate** says what an agent may do and up to which amount:

```json
{
  "v": 1,
  "type": "stet-mandate",
  "agent": "agent:example.com/support-bot",
  "signed_by": "person:owner@example.com",
  "actions": ["answer_questions", "issue_refund"],
  "limits": [{ "action": "issue_refund", "max_per_action": "50.00", "max_per_day": "200.00", "currency": "USD" }],
  "expires": "2027-12-31"
}
```

Check before the call, record after it:

```bash
stet act check --action issue_refund --amount 20.00 --currency USD --mandate mandate.json
# allow, exit 0: "inside the mandate"
stet act check --action issue_refund --amount 80.00 --currency USD --mandate mandate.json
# deny, exit 3: "80.00 USD is over the limit of 50.00 per issue_refund"
stet act check --action delete_account --mandate mandate.json
# deny, exit 3: not in the mandate's actions

stet act record --action issue_refund --agent agent:example.com/support-bot \
  --decision allow --outcome ok --amount 20.00 --currency USD
# a signed receipt; it counts toward max_per_day ("spent_today": "20.00" on the next check)
```

Two calls at the same moment: `stet act check --reserve` holds the amount, and `stet act record --reservation <id>` ends it. Record each call that ran, with its real amount: a receipt without an amount blocks the daily limit until a person repairs it. Ready hooks: [llm/hooks.md](llm/hooks.md).

**Sign the mandate** (since 0.20). `signed_by` alone is a name. The person it names signs the mandate with the key listed for them in `.stet/people.yml`:

```bash
stet person keygen --out ~/.stet-owner             # the owner's own key, once; it asks for a password
stet person add person:owner@example.com --pub ~/.stet-owner/person.pub.pem
stet mandate sign mandate.json --by person:owner@example.com --key ~/.stet-owner/person.pem
# writes mandate.json.sig.json; the mandate file itself does not change
stet mandate verify mandate.json
# ✓ signed by person:owner@example.com; exit 1 for "not signed" or "bad"
```

A mandate edited after signing, or signed with another key, makes `act check` deny (`mandate_bad_signature`, exit 3) and `stet gateway` refuse to start. To deny unsigned mandates too, set `mandate: { require_signature: true }` in `.stet/config.yml` (off by default) and run `stet pin`, or set `STET_REQUIRE_MANDATE_SIGNATURE=1` in the environment of the agent's runner. A hand edit of `people.yml` or of that flag after the pin makes every mandate check deny until a person runs `stet pin`. A limit with `max_per_day` also needs a whole receipt log: when lines were deleted, the check denies until a person runs `stet receipts accept-head --reason "..."`.

Kill switch: `stet act stop --reason "..."` makes every check deny (exit 3) until `stet act resume`.

`act check` in a hook runs inside the agent, so a broken agent can skip it. To run the check outside the agent, put `stet gateway` in front of the real MCP server ([llm/gateway.md](llm/gateway.md) has the setup step by step). Every tool call then gets the kill switch, the mandate check and a receipt signed with the gateway key. See [GATEWAY.md](GATEWAY.md).

## 4. Verify another agent

```bash
stet agent verify agent:acme.com/support-bot    # or a serial, a domain, a certificate URL or a file
stet agent verify acme.com --receipts receipts.jsonl   # also check its receipts against the certificate
stet agent verify acme.com --receipts receipts.jsonl --act all   # per past action: authorization, and was it still in force then
```

Exit 0 only for a valid Stet Certified agent. It checks the signature, the chain to the Stet root, expiry, revocation, the public issuance log, and that the operator's domain lists the certificate. A step that cannot run (offline, or the domain does not answer) is a warning such as `revocation not checked`. Add `--strict` to make it, a revocation list that is out of date, or a receipt log without the last receipt that the certificate names, fail (`strict_unchecked`, exit 1): use it where a decision depends on the result. Agents use the MCP tool `stet_agent_verify`.

In a browser: [vantar.xyz/stet/verify](https://vantar.xyz/stet/verify) runs the same check on a pasted certificate. The certificate stays in your browser; the page only reads the public registry.

## 5. A certificate for your agent

The short way (since 0.29), free and without an account:

```bash
stet agent start         # asks for your domain, a name, and what the agent may do
# put the folder website/ on your website, then:
stet agent check         # does your website confirm the agent? exit 0
stet agent start --renew # each 90 days: a new certificate, the same key
```

Now anybody can run `stet agent verify agent:example.com/support-bot` and reads: "The domain example.com confirms this agent. Stet did not check it." The exit code stays 1, because Stet checked nothing. Who takes that as enough adds `--accept domain-confirmed`.

The same in single steps, when you have a mandate already:

```bash
stet agent init --id agent:example.com/support-bot --operator "Example Inc" \
  --domain example.com --mandate mandate.json      # writes .stet/agent/request.json and .stet/agent/mandate.json
stet agent self-declare --days 90                  # free, signed with your own key
stet agent verify .stet/agent/self-declared.json
# "status": "self_declared", "label": "Self-declared, not checked by Stet", exit 1
```

A self-declared certificate shows what your agent is and may do, signed by you. It never shows the Stet mark, and `agent verify` exits 1 for it. In `stet act check --cert` and `stet gateway --cert` it counts only with `--allow-self-declared`. Verified and Audited certificates are issued by Stet on request: a person sends `.stet/agent/request.json` and `.stet/agent/mandate.json` to hello@vantar.xyz. The steps before and after that: [llm/certificate.md](llm/certificate.md).

## All documents

| Document | Read it when you |
|---|---|
| [llm/index.md](llm/index.md) | are an LLM that sets up or uses Stet: facts, gateway, hooks, certificate, verify, errors, commands, upgrade |
| [README.md](README.md) | want the overview and every feature in short |
| [AGENTS.md](AGENTS.md) | are an agent that works on a fact folder or on this code |
| [SPEC.md](SPEC.md) | implement or parse the fact certificate (the `stet:` frontmatter block) |
| [RECEIPTS.md](RECEIPTS.md) | verify receipts yourself, or need the mandate and `act` rules in full |
| [GATEWAY.md](GATEWAY.md) | run the check outside the agent, as an MCP proxy |
| [AGENT-CERT.md](AGENT-CERT.md) | issue, read or verify agent certificates; reason codes |
| [INSURERS.md](INSURERS.md) | are an insurer or a broker with an application for AI cover |
| [ANSWERS.md](ANSWERS.md) | are asked 16 questions by a buyer or an auditor, or ask them |
| [EVIDENCE.md](EVIDENCE.md) | are a tester (red team, guardrails) who signs what you tested |
| [INFERENCE.md](INFERENCE.md) | run the model at an inference provider with hardware attestation |
| [DEALS.md](DEALS.md) | let two agents sign the same terms |
| [AUDITORS.md](AUDITORS.md) | audit an agent that moves money or changes records |
| [LIMITS.md](LIMITS.md) | need to know what Stet proves and what it does not |
| [SECURITY.md](SECURITY.md) | found a security problem, or want the security model |
| [docs/scitt-mapping.md](docs/scitt-mapping.md), [docs/audit-record-mapping.md](docs/audit-record-mapping.md) | map receipts to SCITT or the Audit Record Contract |
| [VISION.md](VISION.md) | want to know where Stet is going |
| [TRADEMARKS.md](TRADEMARKS.md) | want to use the Stet name or mark |

Every command also has help: `stet` with no arguments lists all commands and options.
