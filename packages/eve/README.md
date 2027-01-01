# @stetdev/eve

Limits, approvals and signed receipts for [eve](https://eve.dev) agents.

Your agent can refund, pay or delete. You write down what it may do, in one file. [Stet](https://github.com/Vantar-AI/stet) reads that file before each tool call: the call runs, waits for a person, or does not run. Each decision goes into a signed log that you can check yourself.

- **One daily limit for all copies of the agent.** The amounts are in your Postgres database, under a lock. Four copies that pay at the same moment share one limit.
- **A person for the large ones.** Over the amount that you set, eve asks for approval as usual.
- **The same invoice once.** `once_by` finds a second payment with the same invoice number and asks a person.
- **A stop for everything.** `npx @stetdev/eve stop` stops the calls in all copies.
- **An error means no.** No database, no key, a changed log: the call does not run.

## Install

You need Node.js 24 and eve 1.28 or newer. In the root of your eve project:

```bash
npm install @stetdev/eve   # in a pnpm project: pnpm add @stetdev/eve
npx @stetdev/eve init
```

`init` makes a signing key in `.env.local`, a first `agent/mandate.json` and `agent/extensions/stet.ts`, also in each subagent. It does not change a file that is there already. Then add the check to `agent/agent.ts`:

```ts
import { defineAgent } from "eve";
import { stetApproval } from "@stetdev/eve/policy";
import mandate from "./mandate.json" with { type: "json" };

export default defineAgent({
  model: "anthropic/claude-sonnet-5",
  approval: stetApproval({ mandate, approvers: "requester" }),
});
```

An extension cannot set the approval of an agent, so this line is yours to add. Without it Stet checks nothing.

For production set two environment variables: `STET_KEY` (from `.env.local`) and `STET_DATABASE_URL`, a Postgres address. `DATABASE_URL` and `POSTGRES_URL` work too. Stet makes its own three tables (`stet_eve_*`). The key is never in the database. Without a database the calls do not run. For `eve dev` and `eve eval` on one computer, `STET_DIR` (from `init`) is a local folder. `eve start` and servers do not accept it, because each copy would have its own limit.

If the log shows a "SECURITY WARNING" about SSL modes, it comes from the Postgres driver `pg`. Change `sslmode=require` to `sslmode=verify-full` in the address and it goes away.

eve gives a subagent the approval rule of the agent, but not its extensions. So each folder in `agent/subagents` needs its own `extensions/stet.ts`, or its calls get no result in the log and count as `unknown` after a day. `npx @stetdev/eve check` finds a missing one, but not a subagent that another extension brings. A subagent is a tool for the agent that calls it, so its name must be in the mandate too, for example `"actions": ["refund", "payer"]`.

## The mandate

```json
{
  "v": 1,
  "type": "stet-mandate",
  "agent": "agent:example.com/support",
  "signed_by": "person:you@example.com",
  "actions": ["refund", "read_order"],
  "limits": [{ "action": "refund", "max_per_action": "50.00", "max_per_day": "500.00", "currency": "USD" }],
  "tool_map": { "refund_charge": { "action": "refund", "amount_arg": "amount", "currency_arg": "currency" } },
  "human_approval_over": "30.00 USD",
  "expires": "2027-12-31"
}
```

`tool_map` says which argument of your tool is the amount. A tool that is not in the mandate does not run. If you want Stet to look only at the tools in the mandate, use `unlisted: "ignore"`. Then a tool with almost the same name as a listed one (`crm__refund_charge`) still does not run. All fields: [RECEIPTS.md](https://github.com/Vantar-AI/stet/blob/main/RECEIPTS.md). `npx @stetdev/eve check` reads the file and says if it works.

## Who may approve

- `approvers: "requester"`: the person whose turn made the call. That person must be signed in: with an anonymous channel nobody can approve.
- `approvers: { "<principalId>": "anna@example.com" }`: only these people. The id is the `principalId` that your eve channel gives, and the receipt names the email. With more than one channel, or when the id has a `/` in it, write `"<authenticator>/<principalId>"`.

The name in the receipt is what eve's login says. It is not the signature of that person.

## The receipts

```bash
npx @stetdev/eve export --to ./receipts
npx @stetdev/stet receipts verify --root ./receipts
```

A call that failed or was cut off after it was free to run is `unknown`: the money may be gone, so the amount counts for the day. After a crash eve can start a call a second time. Stet then asks a person, or stops it when a person had approved it already. A call that waits for a sign-in is not a crash: it goes on after the sign-in, with the same approval. Only when one turn makes the same call twice and one of them waits for a sign-in, Stet may ask again or stop the second one.

## What it does not do

- It runs inside your agent. Code of the agent itself can go around it. If the agent must not have the key of the payment service at all, put `stet gateway` in front of that service instead.
- Tested with eve 1.28. Stet gives eve an object with a check of the call and a check of the person who approves. eve documents that form for one tool, and 1.28 also runs it for the whole agent. After an update of eve, try a call that your mandate forbids before you go live.
- Tools that the model provider runs, such as its own web search, do not go through eve's approval. Stet does not see them.
- Signed approvals (`approvers` in the mandate), `on_behalf`, `certified_agent`, `payee_list` and `history` need `stet gateway`. The extension refuses such a mandate at the start.
- Who can write to your database can also take receipts away, and a new copy of the agent cannot always see that. Export the log from time to time and keep it somewhere else.
- After you restore the database from a backup, restart all copies of the agent.
- The database has the tool, the action, the amount, the time, the approver and a SHA-256 of the arguments, in clear text. The arguments themselves are not there, but somebody can guess short ones from the hash.
- The first `STET_KEY` that writes to a database belongs to that log, and there is no change of the key yet. Do not use the key of your computer with the production database.
- The clock of the server and of the database may differ by half a second. With more the calls do not run.
- The limit is for the day in UTC.

MIT. Made by [Vantar](https://vantar.xyz/stet).
