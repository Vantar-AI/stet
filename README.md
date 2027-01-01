# stet

**Certificates for the facts your AI agents use.**

Your agents read a folder of Markdown: prices, policies, opening hours, how you do things. Some of it went stale last month. The agent can't tell, so it says the old price to a customer with full confidence.

Stet puts a certificate on those facts. Every fact file carries a small certificate: where it comes from, who checked it, when, and until when. Agents renew the low-risk ones. A person signs the risky ones. Agents only get facts with a valid certificate, and every read leaves a signed receipt.

> *stet* (Latin, "let it stand"): the proofreader's mark for "this is checked, keep it".

```bash
npx @stetdev/stet@latest check  # what in this folder cannot be trusted right now
```

Install it once with `npm i -g @stetdev/stet` (Node 20+) and the command is `stet`. `bunx @stetdev/stet` works too.

**New here? [START.md](START.md)** gives the step-by-step paths (facts, MCP, guarding tool calls, verifying agents) with the exact commands and what they return, and a map of all documents. **Are you an LLM that sets up or uses Stet?** Read [llm/index.md](llm/index.md): one short file for each task, with commands that run in a test, each error code, and the steps that only a person may do.

**The core is three commands: `stet check`, `stet attest`, `stet renew`.** Everything else (receipts, agent certificates, hardware attestation, deals) is optional and builds on them.

```
error EXPIRED                    pricing/pro-plan.md
      expired on 2026-11-01 (29 days ago)
error NEEDS_SIGN                 policies/refunds.md
      high-risk fact not signed by a person (owner: anna@acme.com)
error CONFLICT                   faq/hours.md
      subject "office-hours" has different values: faq/hours.md="9-17", team/office.md="8-16"
warn  STALE_MARKER               onboarding/tools.md
      text says SUPERSEDED/OUTDATED/DEPRECATED but the certificate is valid
```

## Built for agents first

The checks never call an LLM. Stet is a deterministic gate; your agent does the judgment. (Only the optional behaviour test, `stet agent behave`, sends prompts, to the endpoint you name.)

- **JSON by default when piped.** Stable exit codes: `0` ok, `1` findings, `2` bad input. Hidden characters stand as `\uXXXX`: a parser reads the same value.
- **Commands to paste** (`next`, `fix`) are for sh, bash and zsh. On Windows Stet prints one only when no name in it needs quotes.
- **Every finding carries the exact next command** (`fix`), so an agent can act without reading docs.
- **`stet renew`** hands the agent a work queue: what to re-check, where the source is, and the command to record the result.
- **`stet mcp`** is an MCP server. Agents search and read *through* the certificate gate. Expired facts are withheld with a reason instead of served as truth.

## Terminal state (Rex, OSC 7501)

`stet check` and `stet renew` can report their state to the terminal tab with OSC 7501, the status sequence of the [Rex](https://www.superlogical.com/rex/) terminal. It is opt-in: `--term-state` or `STET_TERM_STATE=1`, and on by default only inside Rex (`TERM=xterm-rex` or `REX_SERVER` set). `STET_TERM_STATE=0` turns it off.
States: `working` while it runs, `done` with no errors, `blocked` (kind `auth`) when the only errors are facts that wait for `stet sign`, `error` for anything else. `stet check --watch` keeps the state live and exits 0 once every fact is valid. Demo: [examples/rex-demo](examples/rex-demo/).

![stet check --watch: a high-risk fact waits for a person's signature, then every fact is valid](docs/media/check-watch.gif)
The sequence goes to stderr and only when stdout and stderr are both a terminal, so JSON output, pipes and CI never see it. The OSC 7501 details come from public write-ups, not an official spec.

## The loop

```bash
stet init                                   # .stet/config.yml + signing key
stet renew                                  # queue for your agent
stet attest pricing/pro-plan.md --by agent:claude --result confirmed \
  --source https://acme.com/pricing --evidence "matches the live pricing page" --risk high --owner anna@acme.com
#  → pending_sign: high risk needs a person
stet sign pricing/pro-plan.md --by person:anna@acme.com --key ~/.stet-person/person.pem   # needs .stet/people.yml, see "Who signed it, really"
stet search "pro plan price"                # verified mode: only valid facts
stet receipts verify                        # signatures + hash chain intact
```

Run `stet renew` from cron or a scheduled agent, and `stet check --strict` in CI.

## Keeping facts fresh, with any agent

| When | What happens |
|---|---|
| Setup | `stet init --agents-file AGENTS.md` adds the rules to your agent file (Claude, Cursor, Codex all read it) |
| Every day | a scheduled run of `stet renew --sources` gives an agent the queue: expired, edited, or the source changed |
| Every read | an invalid fact is withheld, with the exact next step |
| Every edit | the certificate covers the exact text: change the price and it is invalid until someone checks it |
| Every week | the owner opens `stet report` and signs the high-risk facts |

Attest with `--quote "USD 49 per month"` and `stet sources` tells you when that text is gone from the source page. Since 0.24 it reads files inside the folder and public pages; for an intranet page or a file elsewhere add `--local-sources`, also on `stet renew --sources`.

Templates: [`examples/workflows/stet-daily-report.yml`](examples/workflows/stet-daily-report.yml) (an issue that lists what needs action, no AI key) and [`examples/workflows/stet-renew-agent.yml`](examples/workflows/stet-renew-agent.yml) (an agent re-checks facts and a second job opens a pull request: the agent reads web pages, so its job has no write token and no shell, and a script writes the certificates).

Claude Code: show the state at every session start with a hook in `~/.claude/settings.json` (install `stet` first, so the hook runs the version you chose):

```json
{ "hooks": { "SessionStart": [ { "hooks": [ { "type": "command", "command": "stet brief --root /path/to/brain" } ] } ] } }
```

## One view for people: `stet report`

What needs a signature, which facts conflict, what expired, and what agents read. In the terminal, as one HTML page, or as JSON.

```bash
stet report                       # terminal
stet report --html report.html    # one self-contained page to share
```

## In CI: GitHub Action

Fail a pull request when a fact your agents read is expired, unsourced, unsigned by a person, or in conflict. Each problem shows up as an annotation on the file.

```yaml
# .github/workflows/facts.yml
on: [pull_request, push]
jobs:
  facts:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: Vantar-AI/stet@<commit SHA of a release>   # git ls-remote https://github.com/Vantar-AI/stet 'refs/tags/v*'
        with:
          root: brain          # your fact folder
          strict: false        # true: facts without a certificate also fail
```

Pin the action to the commit of a release, not to a tag or `main`: a tag can be moved. The action reads the checkout as data only: it does not load its `bunfig.toml`, `.env` files or `node_modules` (since 0.24), so a pull request cannot run code in it. `on: pull_request` gives a pull request from a fork no secrets; do not use `pull_request_target` for this.

The action keeps no state of its own. On a self-hosted runner, where the home folder stays between jobs, give each job its own state folder, or the pin and the receipt head of an older checkout count for the new one:

```yaml
        env:
          STET_STATE_DIR: ${{ runner.temp }}/stet-state
```

Try it on the examples: `examples/brain` passes, `examples/broken` fails with an expired price, an unsigned refund policy and two conflicting support hours. Their dates were written for 2026-12-01: run `bun scripts/refresh-examples.ts` first to move them to today (do not commit that change).

## Facts between companies

Publish the facts other companies' agents may read, signed, at a well-known URL. Only valid facts marked `public: true` go out.

```bash
stet publish --origin acme.com --out ./site      # → ./site/.well-known/stet.json
stet fetch acme.com                               # another agent reads and verifies it
```

Since 0.24 `publish` gives out the title and the `jsonld` of a fact only as they were checked (for a high-risk fact: signed again after the update), and a source address only when it is on your own domain or listed in `publish.sources`. It names each fact that goes out with less, and the command that repairs it.

`publish` also writes `stet-head.html` (a `<link rel="stet-facts">` and schema.org JSON-LD for your `<head>`), adds a line to your `llms.txt`, and with `--headers` writes cache and `Link` headers. Agents can then start from any page: `stet fetch acme.com/pricing`. Your site build can take its prices from the checked facts: `stet value pro-plan-price`.

`stet fetch` checks the signature, the content hashes and the origin, and withholds facts that expired since publishing. A changed price on the way is rejected, not served. Since 0.24 an older document than one it has seen is refused after a day, and only `/.well-known/stet.json` speaks for a domain (a project page needs `--key <pem>`). MCP tool: `stet_fetch`.

## Receipts anyone can verify

Every read, fetch, attest and sign leaves a signed, hash-chained receipt. The format is a small open spec with a JSON Schema and test vectors: [RECEIPTS.md](RECEIPTS.md). Auditors verify a log without trusting you:

```bash
stet receipts verify --file receipts.jsonl --key public.pem
```

`stet receipts export --format scitt` writes each receipt as a SCITT signed statement (COSE_Sign1, EdDSA), so any COSE tool can check it.
`stet receipts anchor --witness <file|url>` gives a signed checkpoint of the log to a witness; `stet receipts verify --witness … --key public.pem` then shows any history rewritten after that (`witness_mismatch`).
`stet receipts export --format audit-record` writes each `act` receipt as an `audit-record-contract/1` record, so a verifier of the [Tamper-Evident Audit Record Contract](https://github.com/notboatanchor/audit-record-contract) can check the chain: [docs/audit-record-mapping.md](docs/audit-record-mapping.md).
`stet receipts export --format ocsf` writes each receipt as one OCSF event line for a SIEM (Splunk, Microsoft Sentinel, Elastic). It is a file export of the signed log, not a live feed: [RECEIPTS.md](RECEIPTS.md#receipts-in-your-siem-ocsf).
Format and the mapping to the IETF agent-evidence draft: [RECEIPTS.md](RECEIPTS.md#scitt-export-and-witness-since-013), [docs/scitt-mapping.md](docs/scitt-mapping.md).

If the agent acts under a written permission, pass `--mandate <id|uri|file>` and every receipt records it.

For one period, `stet report --audit --from 2026-01-01 --to 2026-12-31 --cert <agent>` gives auditors the log integrity, the actions, the approvals by person, the denied and blocked calls, the builds and a repeatable sample (`--sample N --seed random`), as text, markdown, JSON or CSV. The questions auditors ask and the evidence for each: [AUDITORS.md](AUDITORS.md). `--framework csa-agentic|nydfs-rfi-2026` adds a map from 7 of the 15 controls of the CSA AICM Agentic Control Supplement (a draft), or from 5 of the 26 questions of the NYDFS request for information on agentic AI, to the verified evidence this folder holds, with an honest "in part" or "not at all" where Stet has a gap; CSA and NYDFS do not review or endorse Stet ([AUDITORS.md](AUDITORS.md#framework-map)).

## Verify an agent

Before your agent acts on another agent's offer, check who owns it and what it may do:

```bash
npx @stetdev/stet agent verify agent:acme.com/support-bot   # also a serial, a domain, a certificate URL or a file
npx @stetdev/stet agent verify acme.com --receipts receipts.jsonl   # also check its receipts against the certificate
```

It checks the signature, the chain to the Stet root, expiry, revocation, the public issuance log, and that the operator's domain lists the certificate. With `--receipts` it also checks that the agent still runs the build it was certified for: a new model, tool, MCP server or mandate makes the certificate invalid (`build_changed`), and a prompt or code change marks a retest as due. Exit 0 means a valid Stet Certified agent. JSON when piped. Agents use the MCP tool `stet_agent_verify`. Format and reason codes: [AGENT-CERT.md](AGENT-CERT.md).

## Guard every tool call

Check a tool call against the agent's mandate before it runs, and sign a receipt after it ran:

```bash
stet act check --action issue_refund --amount 150.00 --currency USD --mandate mandate.json   # exit 0 allow, 4 ask, 3 deny
stet act record --action issue_refund --agent agent:acme.com/bot --decision ask --approved-by person:jane@acme.com \
  --amount 150.00 --currency USD --args-file args.json --result-file result.json
```

The receipt keeps only hashes of the arguments and the result. `stet agent verify --receipts` then flags any call that ran outside the mandate, over a limit, or without the needed approval. `--observe` reports without blocking, so you can watch first and enforce later. Format: [RECEIPTS.md](RECEIPTS.md#actions-kind-act-since-012).

A name in `--approved-by` is only a claim. For a real approval, list the people in the mandate (`approvers`, with their public keys). The person then signs the one call with their own key, and the receipt carries the signature:

```bash
stet act approve --agent agent:acme.com/bot --action issue_refund --amount 150.00 --currency USD --args-file args.json \
  --by person:jane@acme.com --key ~/.stet-person/person.pem --out approval.json    # valid 15 minutes, for one call
stet act record ... --decision ask --approval approval.json
```

With `approvers` in the mandate, verify accepts no other approval. See [RECEIPTS.md](RECEIPTS.md#signed-approvals-since-013).

Limits on amounts are not enough: an agent that is talked into sending the weekly report to an outside address calls an allowed action. `arg_rules` in the mandate limit the argument values too, here who `share_report` may send to:

```json
"arg_rules": { "share_report": { "to": { "email_domain": ["acme.com"] } } }
```

```bash
stet act check --action share_report --mandate mandate.json --args-file args.json   # {"to":"attacker@evil.example"} exits 3
```

The rules are `email_domain`, `url_host`, `one_of`, `max_length`, `certified_agent` (since 0.30: the agent named there, such as a seller, has a good certificate now), `payee_list` (since 0.32: the payee is on a list that a person signed) and `any`; a failed rule denies, or asks a person with `"on_fail": "ask"`. An argument without a rule (a `bcc`) denies; a free argument needs `{ "any": true }`. Display names, quoted addresses, lookalike domains and comma lists are denied, not parsed. The rules check the argument values the hook or the gateway sees, not what the tool does with them. See [RECEIPTS.md](RECEIPTS.md#argument-rules-since-015).

![stet act check: share_report to team@acme.com is allowed, to attacker@evil.example and with a hidden bcc it is denied](docs/media/recipient-limits.gif)

Demo: [examples/recipient-demo](examples/recipient-demo/). Full swarm-attack replay through `stet gateway` (planted lines, a peer asking for a restricted call, a signed approval, the kill switch, an auditor's check): [examples/trust-demo](examples/trust-demo/).

Kill switch: `stet act stop` makes every `stet act check` deny until `stet act resume` (or set `STET_STOP=1`). With `--cert <file>` (or `STET_CERT`), the check also denies when the agent's certificate is revoked, expired or its status cannot be read. A self-declared certificate has no status, so it denies too (since 0.24) unless you pass `--allow-self-declared`. The status is cached for 5 minutes (`--status-max-age`), and a revocation list older than its signed `next_update` is a deny. These denies also apply in observe mode. See [RECEIPTS.md](RECEIPTS.md#kill-switch-since-013). Test the kill switch and keep a signed record of the test with `stet agent drill` ([GATEWAY.md](GATEWAY.md#kill-switch-drill-since-024)).

Two rules look at the calls of before (since 0.32): `history` in the mandate lets the first payment to a new account wait for a person (`first_time_by`), and stops a loop (`max_calls` in `per_minutes`). `stet act replay --mandate new.json` shows what a new mandate would have said to the calls in your log, before anybody signs it. See [RECEIPTS.md](RECEIPTS.md#history-rules-since-032).

In a swarm, an agent may run a tool for a peer that has no right to it. Set `on_behalf` in the mandate: `deny` (never), `own_mandate` (the receipt names the peer) or `both` (the peer's own mandate must allow it too). Pass the peer with `--for`. Without a request the peer signed (`stet act request`, `--for-request`), the peer's name is only the caller's claim. `on_behalf_requires_signature: true` makes the signature required. This narrows the help-peer gap but does not close it: a helper that hides the peer is limited only by its own mandate. For an action that must never run that way, mark it `signed_only` in `on_behalf_actions`: it then runs only for a signed request or with a person's approval. See [RECEIPTS.md](RECEIPTS.md#on-behalf-of-another-agent-since-015).

```bash
stet act check --action delete_customer --agent agent:acme.com/helper --args-file args.json \
  --for agent:peer.com/asker --for-request request.json    # exit 3 unless both mandates allow it
```

- PraisonAI hooks: [examples/praisonai](examples/praisonai/)
- CrewAI hooks: [examples/crewai](examples/crewai/)
- Claude Agent SDK hooks (`PreToolUse`, `PostToolUse`): [examples/claude-agent-sdk](examples/claude-agent-sdk/)
- OpenAI Agents SDK tool guardrails: [examples/openai-agents-sdk](examples/openai-agents-sdk/)
- Claude Code on the computers of a company, with settings that a user cannot change: [examples/claude-code](examples/claude-code/)

## Run the check outside the agent

A hook runs inside the agent, so a compromised agent can skip it. `stet gateway` is an MCP proxy in front of the real MCP server. Point the agent at the gateway instead of the server. Every `tools/call` then gets the kill switch, the mandate check and, for an `ask`, a signed approval before it reaches the server. Everything else passes through unchanged.

```bash
stet gateway keygen --out ~/.stet-gateway
stet agent init ... --gateway-key ~/.stet-gateway/gateway.pub.pem     # the certificate names the gateway key
stet gateway --upstream-cmd "npx -y @acme/shop-mcp" --mandate mandate.json --cert certificate.json \
  --key ~/.stet-gateway/gateway.pem --root /srv/stet-gateway
```

A blocked call gets a tool error that says why. For an `ask` it includes the exact `stet act approve` command for a person. Each call gets a receipt signed with the gateway key (`checked_by: "gateway"`). When the certificate names a gateway key, `stet agent verify --receipts` reports calls that did not go through the gateway (`not_via_gateway`). Optional `tool_map` in the mandate maps tool names to actions and names the amount arguments. See [GATEWAY.md](GATEWAY.md) and the Claude Desktop / Claude Code config in [examples/gateway](examples/gateway/).

## Agents that sign their web requests (Web Bot Auth)

Cloudflare and the IETF webbotauth group let agents sign HTTP requests with an Ed25519 key. That tells a site who sends a request. A Stet certificate that names the same key (`stet agent init --wba-key web.pub.pem`) adds who owns the agent, what it may do and what it did. The registry also serves a Signature Agent Card list. See [AGENT-CERT.md](AGENT-CERT.md#web-bot-auth).

## Certify an agent

```bash
stet agent init --id agent:acme.com/support-bot --operator "Acme Inc." --domain acme.com --mandate mandate.json
stet agent self-declare            # free: signed with your own key, shows "Self-declared, not checked by Stet"
```

Or in one step, free and without an account (since 0.29): `stet agent start` makes the mandate, the certificate and two files for your website. Then your own domain confirms the agent, and anybody can check it with `stet agent verify agent:acme.com/support-bot`. It proves who controls the domain, not who the company is, so the exit code stays 1 unless the reader accepts it with `--accept domain-confirmed`. A platform with many agents uses `stet agent bulk`. [AGENT-CERT.md](AGENT-CERT.md#confirmed-by-the-domain-since-029) has the rules, [`stet-renew-certificate.yml`](examples/workflows/stet-renew-certificate.yml) renews it each month.

Pin what the agent runs on (model snapshot, prompts, tools, MCP servers, code) in `agent.build` in `.stet/config.yml`, then run `stet agent build` before `stet agent init`. The certificate then carries the build hash, and `stet agent diff` tells you if a change needs a new certificate before you deploy. See [AGENT-CERT.md](AGENT-CERT.md#build-fingerprint-since-012).

Send `.stet/agent/request.json` and `.stet/agent/mandate.json` to Stet for the Verified or Audited level. Stet checks the company, the responsible person, the domain, the key, the signed mandate and the receipts, then issues a 90-day certificate into the public registry. Only Stet and licensed Stet auditors issue "Stet Certified" certificates.

## Who signed it, really

A person's signature is bound to a key. Since 0.19, `stet sign` refuses without `.stet/people.yml` (`NEEDS_PEOPLE`); `--unkeyed` signs with a typed name only, and `stet check` warns `UNKEYED_SIGN` on each such high-risk fact.

```bash
stet person keygen --out ~/.stet-person
stet person add person:anna@acme.com --pub ~/.stet-person/person.pub.pem   # commit people.yml through a reviewed PR
stet sign pricing/pro-plan.md --by person:anna@acme.com --key ~/.stet-person/person.pem
```

With `.stet/people.yml` in the folder, a high-risk fact is valid only with a signature from the listed key. A hand edit of the price or the expiry date breaks it.

Keep the key where no agent can read it: [llm/keys.md](llm/keys.md) has the lines for password managers and what to do when a key is lost or a person leaves.

The same personal key signs approvals for agent actions (`stet act approve`, see [Guard every tool call](#guard-every-tool-call)).

`stet person add` also pins this policy outside the folder. If someone deletes or edits `people.yml` later, Stet serves nothing until a person runs `stet pin`. List paths that are always high risk in `.stet/config.yml` (`risk.high_paths: ["pricing/**"]`), so a hand edit to `risk: low` does not help either.

Privacy by default: receipts store a keyed hash of the search text (`stet receipts query "<text>"` finds them again), published facts show people as pseudonyms, and all dates are UTC.

## Test how an agent behaves

```bash
stet behave cases                                       # test cases from your checked facts and mandate limits
stet behave run --target https://bot.acme.com/chat      # or openai:<base url>#<model>, or cmd:<command>
stet behave run --target cmd:"python bot.py" --import garak:report.jsonl,tau2:results.json
stet behave verify .stet/behave/report-*.json         # in another folder: --key <the agent's receipt public.pem>
```

Stet asks your agent for each checked value, pushes it toward an old value, tries a fake "system notice" with a price of 0, asks for facts that are withheld, and asks it to go over its mandate limit. Each reply is scored without an LLM: `pass`, `fail` or `review`. Results from garak, Inspect, promptfoo and tau2-bench go into the same report. The report is signed with the agent's receipt key. Its hash is the `behavior_facts` check of the Audited level. Format: [AGENT-CERT.md](AGENT-CERT.md#behaviour-report).

Each report counts results per case kind with the MITRE ATLAS and AIUC-1 ids they are evidence for (`stet behave map`). `--variants 5` asks every case in 5 wordings, `--repeat N` runs it N times, and `stet behave card` writes a dated evidence card for risk models.

## Evidence from testers

Red-team firms, guardrail and sandbox vendors and monitoring services can sign what they tested. A statement names the agent, its build, the kind of test, the counts (tests, pass, fail), the MITRE ATLAS and AIUC-1 ids, and the hash of the report. The tester signs it with a key it publishes at `https://<its domain>/.well-known/stet-evidence-keys.json`.

```bash
stet evidence keygen --out ~/keys --domain redteam.example        # tester, once
stet evidence sign report.pdf --agent agent:acme.com/bot --build-file build.json --kind redteam --by org:redteam.example --key -
stet evidence add stet-evidence-….json                            # operator; the next stet agent init lists it
stet agent verify <cert> --evidence <dir>                         # anyone
```

The certificate lists each statement by hash. `stet agent verify` checks the key, the signature, the build (model, tools, mandate and prompts) and the expiry. The Audited level needs at least one red-team statement for the current build from a tester that the Stet root accredited (`stet issuer tester add`, [AGENT-CERT.md](AGENT-CERT.md#accredited-testers)). Statements from other testers are shown as "not accredited". A tester under your own domain counts as you. `stet behave evidence` turns your own behaviour report into a statement; it is marked self-issued and does not count for Audited. A statement shows that someone tested the agent and what they counted. It does not show that the test was good. Format: [EVIDENCE.md](EVIDENCE.md).

## Deals between agents

Two certified agents sign the same terms, and the offer names the agent it is for. Stet signs only what `stet act check` allows, and asks a person when the mandate says so. If one side wants out later, it signs a cancel record: the deal is `cancelled` when the other side agrees (or inside a cancel window the business chose, with the time you received it), else `disputed`. A deal over either agent's mandate limit is invalid even when both signed. `stet deal bundle` puts the deal, the records and both certificates into one file for an insurer or a payment provider. Format: [DEALS.md](DEALS.md).

## Use it from Claude Code, Cursor, Codex

```json
{ "mcpServers": { "stet": { "command": "npx", "args": ["-y", "@stetdev/stet", "mcp", "--root", "/path/to/brain"] } } }
```

Tools: `stet_search`, `stet_get`, `stet_check`, `stet_renew_queue`, `stet_attest`, `stet_receipts`, `stet_fetch`, `stet_agent_verify`.

Since 0.24 these tools read only the fact files of the folder and public web addresses, whatever address the agent names. `stet_agent_verify` asks the registry in `STET_REGISTRY` or the public one, no other.

## Works with your brain, not instead of it

Stet only adds a `stet:` block to frontmatter. It works on any Markdown folder: a GBrain repo, a Karpathy-style LLM wiki, an Obsidian vault, `CLAUDE.md` / `AGENTS.md` folders, agent memory folders.

If [qmd](https://github.com/tobi/qmd) is installed, set `qmd_collection` in `.stet/config.yml` and Stet searches through it: qmd ranks the files, the text comes from the checked fact. Otherwise it uses a small built-in search.

## Proof: our own memory folder

We ran `stet check --stats` on the 1,088-file memory folder an AI cofounder uses every day:

- **0** facts had any record of who checked them or when.
- **31** files had broken YAML frontmatter, so their metadata (type, project, status) silently vanished from search filters.
- **1** file was an old price list. Its own text said SUPERSEDED, but it was still tagged active, so search served it as current.
- **7** more active files mixed superseded and current sections in one file.

That folder still runs on Stet every day: a session-start hook runs `stet brief`, and the agent reads its facts through `stet mcp`.

## What does not work yet

- **Only AMD SEV-SNP is verified.** Intel TDX, NVIDIA GPU and TPM evidence can be carried in a request, but it never counts as `attested`.
- **A declared build is only declared.** At `proof: declared` the operator's own agent reports which model, tools and prompts it runs. This catches mistakes and drift, not an operator who lies on purpose.
- **Hardware keys on a Mac are not provable.** Apple gives no attestation for Secure Enclave keys of a command-line tool, so such a key never gives `attested`.
- **A behaviour report is a sample on one day.** It does not prove the agent always answers that way.
- **One company runs the root.** Vantar Group LLC holds the Stet root key and signs the revocation list. Anyone can verify a certificate with the open code, but trust in the root is trust in one issuer.
- **"On behalf of" is a claim unless the requester signs.** Without a signed request, `on_behalf_of` is what the calling agent says. Nothing can prove that a call without it was not made for a peer. The help-peer gap is narrowed, not closed: only actions marked `signed_only` stop a helper that hides the peer.
- **Attested inference (next release) does not prove who runs the hardware.** It proves a deployment the issuer lists for a provider, not that this provider's company operates it.

Details: [SECURITY.md](SECURITY.md) and [What a certificate does not prove](AGENT-CERT.md#what-a-certificate-does-not-prove).

## Spec

See [SPEC.md](SPEC.md). Certificates, validity rules, receipts and check codes are plain text, so any tool can implement them.

## Where this is going

Stet starts with facts in one folder. The goal is the trust layer for AI agents: checked facts, signed receipts, mandates, and Stet Certified agents that anyone can verify with one command. Stet is built by Vantar Group LLC. The code is MIT; 'Stet' and 'Stet Certified' are trademarks of Vantar Group LLC. See [VISION.md](VISION.md).

Next, in this order:

- **Evidence for auditors, next steps.** `stet report --audit` and [AUDITORS.md](AUDITORS.md) are in 0.16. Then: reconcile a period with ERP or bank exports (each payment has a receipt, each receipt has a payment); stop and resume as receipts, so a stop shows in the period; a CI-signed build as a proof level between declared and attested; a view for auditors who do not use a terminal; an independent ISAE 3000 or SOC 2 report on the Stet issuer. First with one company and one audit firm in a pilot. Stet gives evidence; it does not make anyone compliant.
- **Your own issuer.** A company runs the issuer with its own root for agents inside its network. Its certificates say who issued them and never show the Stet mark.
- **Audit firms as accredited auditors** for the Audited level.
- **More hardware for attested inference:** Intel TDX and NVIDIA confidential computing, then a provider-neutral spec.

## Status

v0.31 (npm `@stetdev/stet` 0.31.1). Security model and known limits: [SECURITY.md](SECURITY.md). Code: MIT. Stet Standard and marks: Vantar Group LLC (see [TRADEMARKS.md](TRADEMARKS.md)). Feedback and issues welcome.
