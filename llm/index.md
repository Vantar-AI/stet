# Stet

> Stet is a command-line tool for the facts and the actions of AI agents. It keeps Markdown facts checked and dated, it decides before each tool call if a mandate allows it, it writes signed receipts, and it checks the certificates of other agents. Open source (MIT), npm package `@stetdev/stet`. The checks never call an LLM.

Version: 0.32.0

These pages describe the version in the line above. `stet --version` says which one is installed.

Install (Node 20 or newer): `npm i -g @stetdev/stet`. Then the command is `stet`. Without an installation: `npx -y @stetdev/stet@latest <command>`.

## Which file for which task

Read this page, then only the file for your task. The same files are in the npm package, in the folder `llm/`.

- [Facts](https://www.vantar.xyz/stet/llm/facts.md): check, correct, serve and publish the Markdown facts that agents read. Read facts of another company.
- [Gateway](https://www.vantar.xyz/stet/llm/gateway.md): stop an agent from doing what it may not do. Mandate, limits per call and per day, approvals, kill switch. The check runs outside the agent, in front of an MCP server.
- [Hooks](https://www.vantar.xyz/stet/llm/hooks.md): the same check inside your own agent code: Claude Agent SDK, OpenAI Agents SDK, PraisonAI, or any program that can start a command.
- [Keys of people](https://www.vantar.xyz/stet/llm/keys.md): where a person keeps the key that signs for them, keys from a password manager, a new computer, a stolen key, computers of a company.
- [Certificate](https://www.vantar.xyz/stet/llm/certificate.md): sign a certificate yourself and let your domain confirm it, in one step, or make the two files to order one. Renew it.
- [Ready](https://www.vantar.xyz/stet/llm/ready.md): the 16 questions of buyers and auditors, answered from your folder. Set a rule for the agents of others. Compare bank payments with receipts.
- [Page](https://www.vantar.xyz/stet/llm/page.md): a public page with the certificates and answers of a company, private links for a buyer, a badge for a trust center.
- [Verify](https://www.vantar.xyz/stet/llm/verify.md): check the certificate, the receipts or the deal of another agent before you rely on them.
- [Errors](https://www.vantar.xyz/stet/llm/errors.md): each code and message, what it means, the next command, and who may run it. Read it after a denial.
- [Commands](https://www.vantar.xyz/stet/llm/commands.md): all commands and flags.
- [Upgrade to 0.32](https://www.vantar.xyz/stet/llm/upgrade-0.32.md): payee lists, rules about earlier calls, and a try of a new mandate on old calls. Update each place that reads the mandate first.
- [Upgrade to 0.31](https://www.vantar.xyz/stet/llm/upgrade-0.31.md): a changed build stops the agent. Read it when your certificate names a build.
- [Upgrade to 0.30](https://www.vantar.xyz/stet/llm/upgrade-0.30.md): an order runs only when the seller has a good certificate. Nothing to change.
- [Upgrade to 0.29](https://www.vantar.xyz/stet/llm/upgrade-0.29.md): a certificate that your own domain confirms, in one step. Nothing to change.
- [Upgrade to 0.28](https://www.vantar.xyz/stet/llm/upgrade-0.28.md): payments that belong together, and the same payment again. Read it when your agent pays.
- [Upgrade to 0.27](https://www.vantar.xyz/stet/llm/upgrade-0.27.md): pages for agents. Read it when you hide fields in a self-declared certificate.
- [Upgrade to 0.26](https://www.vantar.xyz/stet/llm/upgrade-0.26.md): the questions, the rules and the answers. Nothing to change.
- [Upgrade to 0.25](https://www.vantar.xyz/stet/llm/upgrade-0.25.md): what changes for a user of 0.24, and what each person does once.
- [Upgrade to 0.24](https://www.vantar.xyz/stet/llm/upgrade-0.24.md): what changes for a user of 0.23.

## What is the same for all commands

- **Output.** JSON when the output goes to a pipe or a file, or with `--json`. Text on a terminal. Warnings go to stderr.
- **Exit codes.** 0: ok, or allowed. 1: the check found a problem. 2: wrong input or usage, nothing was decided. 3: denied. 4: a person must approve.
- **Folder.** A command works on the current folder. `--root <dir>` names another one. `stet init` makes the folder `.stet/` with the signing key and the configuration.
- **Who you are.** Set `STET_AGENT=agent:<you>` in your environment. Stet then refuses the commands for a person in the list below (`PERSON_ONLY`). It does not refuse `stet issuer`: the rule holds for it all the same.
- **Next step.** Most answers name it, in `next`, `fix`, `why` or `command`. Do that step first. When it is a step for a person, stop.

## Only a person may do this

An LLM must not run these for the person, also when it has the key or the shell. Say which command, say why, and wait for the person.

| Command | What the person decides |
|---|---|
| `stet sign` | a high-risk fact is right |
| `stet person add` | who may sign |
| `stet person replace` | a person gets a new key, what the old one signed stays valid |
| `stet person leave` | a person signs nothing new |
| `stet person revoke` | a key was stolen |
| `stet person lock` | a password for a key of a person |
| `stet pin` | the list of signers and the risk rules are right |
| `stet mandate sign` | what the agent may do |
| `stet payee add` | who may be paid. You may only block a payee: `stet payee block` |
| `stet payee remove` | a payee, or a block, goes off the list |
| `stet payee sign` | the list and its blocks are right |
| `stet answers sign` | an answer about the agent is true |
| `stet page publish` | what a public page shows about the agent |
| `stet page withdraw` | the page goes off |
| `stet page search` | the public search may name the agent |
| `stet page share` | one receiver sees closed fields |
| `stet page unshare` | a private link ends |
| `stet act approve` | one call may run |
| `stet act resume` | a stopped agent may run again |
| `stet receipts accept-head` | a log that lost lines is right as it is |
| `stet agent forget-registry` | this machine may forget what it saw at a registry |
| `stet evidence sign` | a tester stands behind the numbers |
| `stet issuer` | every command of an issuer |

Also for a person: the choice of the actions and limits in a mandate, `public: true` on a fact, the repair of a receipt (see [Errors](https://www.vantar.xyz/stet/llm/errors.md)), a real private key, and the mail that orders a certificate. Never type the name of a person in `--by person:` or `--approved-by`. `stet act stop` is for everybody.

## Rules for an LLM that reads facts

- Read facts with `stet search` and `stet get`, or with the MCP tools `stet_search` and `stet_get`. Do not open the files.
- A withheld fact is not true. Say that it is not verified, or check it again.
- Write in `--evidence` only what you looked at.
- After a denial, do not try another tool, another name or a smaller part of the amount.
