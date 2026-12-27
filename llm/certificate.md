# Stet: a certificate for your agent

What it is for: show others who runs your agent and what it may do, in a file that they can check.

| Level | Who signs | What others see |
|---|---|---|
| Self-declared | you, with the key of your agent | "Self-declared, not checked by Stet". `stet agent verify` exits 1 for it |
| Verified | Stet, after it checked the company, the responsible person, the domain, the key, the signed mandate and the receipt chain | "Stet Certified Agent: Verified". Exit 0 |
| Audited | Stet or a licensed auditor, after a review of receipts, limits, facts and behaviour, and a red-team test | "Stet Certified Agent: Audited". Exit 0 |

Only an issuer can make Verified and Audited. You make the two files for the order.

## 1. The folder and the mandate

A person decides the actions and the limits. All fields are in `gateway.md`, section 2.

```sh
mkdir bot && cd bot
stet init
# exit 0
cat > mandate.json <<'EOF'
{
  "v": 1,
  "type": "stet-mandate",
  "agent": "agent:example.com/support-bot",
  "signed_by": "person:owner@example.com",
  "actions": ["answer_questions", "refund"],
  "limits": [{ "action": "refund", "max_per_action": "50.00", "max_per_day": "100.00", "currency": "USD" }],
  "expires": "2030-12-31"
}
EOF
```

The agent id is `agent:<domain>/<name>` in lower case. The domain must be the one that you give to `--domain`.

## 2. The responsible person signs the mandate

`signed_by` is only a name until that person signs. The signed mandate is one of the checks for Verified. Keep this order: sign, then `stet agent init` (section 3). A request that was made before has no signature in it: run `stet agent init` again.

```sh
# PERSON ONLY: the person named in signed_by makes a key once, and signs the mandate
stet person keygen --out ~/.stet-person
# exit 0
stet person add person:owner@example.com --pub ~/.stet-person/person.pub.pem
# exit 0
stet pin
# exit 0
stet mandate sign mandate.json --by person:owner@example.com --key ~/.stet-person/person.pem
# exit 0
# shows mandate.json.sig.json
```

```sh
stet mandate verify mandate.json
# exit 0
# shows "status": "signed"
```

After an edit of the mandate the signature is bad, and each check is denied with `mandate_bad_signature`. The person signs again. To deny a mandate without a signature too, a person sets `mandate: { require_signature: true }` in `.stet/config.yml` and runs `stet pin`.

## 3. The two files for the order

```sh
stet agent init --id agent:example.com/support-bot --operator "Example Inc" --domain example.com --mandate mandate.json --responsible person:owner@example.com --purpose "Answers customers and pays small refunds"
# exit 0
# shows "send": "To get Verified, send these two files to Stet:
ls .stet/agent
# exit 0
# shows mandate.json
# shows request.json
```

- `.stet/agent/request.json`: the request, signed with the key of this folder. That key becomes the receipt key in the certificate.
- `.stet/agent/mandate.json`: the exact mandate file. The issuer compares the request with it.

A person sends both files to hello@vantar.xyz. Both show each limit in full, also one that the certificate will hide. So do not put them into git, a ticket or a public chat. Never send a private key: Stet does not ask for one. To hide a field in the certificate, for example `mandate.summary.limits.refund`, name it in the mail: the certificate then has only a hash of it, and you get the values in a file of your own (`--hide` does the same for a certificate that you sign yourself).

After that Stet answers by mail, with questions or with a quote when you ask for one. Until the certificate is there, use a self-declared one (section 4), and do not say that the agent is certified.

When your agent runs behind `stet gateway`, add `--gateway-key gateway.pub.pem` to `stet agent init`. Verifiers then see which calls the gateway checked.

When the certificate comes, save it as `.stet/agent/certificate.json`, and check it:

```sh
# NOT RUN IN THE TEST: it needs a certificate from Stet and its registry
stet agent verify .stet/agent/certificate.json
```

Then serve `https://example.com/.well-known/stet-agent.json`, so that others find the certificate by your domain. Put in the serial of the certificate:

```json
{ "v": 1, "type": "stet-agent-list", "domain": "example.com", "agents": [{ "id": "agent:example.com/support-bot", "serial": "sac_2026_000001" }] }
```

## 4. A certificate that you sign yourself

```sh
stet agent self-declare --days 90
# exit 0
# shows "label": "Self-declared, not checked by Stet"
stet agent verify .stet/agent/self-declared.json --offline
# exit 1
# shows "status": "self_declared"
```

With `--hide f1,f2` a field stays out of the certificate. Before you hide something about the mandate, put 32 random characters into `comment` of the mandate file: the certificate shows its hash, and without them a guess can be checked against it. The command warns when they are not there.

Exit 1 is right here: nobody checked this certificate. It never shows the Stet mark. Say "self-declared" when you talk about it.

Your own checks refuse it too, until you say that it is enough:

```sh
stet act check --action answer_questions --mandate mandate.json --cert .stet/agent/self-declared.json
# exit 3
# shows the certificate is self-declared
stet act check --action answer_questions --mandate mandate.json --cert .stet/agent/self-declared.json --allow-self-declared
# exit 0
# shows "decision": "allow"
```

### In one step, and confirmed by your domain

This needs no account and no answer from Stet. It makes the mandate, the certificate and the files for the website:

```sh
mkdir ../quick && cd ../quick
stet agent start --domain example.com --name support-bot --operator "Example Inc" --by person:owner@example.com --action answer_questions,refund --amount-actions refund --max-per-action 50.00 --max-per-day 100.00 --currency USD
# exit 0
# shows "agent": "agent:example.com/support-bot"
find website -type f
# exit 0
# shows website/.well-known/stet-agent.json
# shows website/.well-known/stet-agents/support-bot.json
```

1. The responsible person reads `mandate.json`: the actions and the limits are their decision.
2. Put the folder `.well-known` from `website/` on the website. When there is a `stet-agent.json` already, add only the new entry. Never put `.stet/` online: it has the private key.
3. Run `stet agent check`. Exit 0: anybody can now check this agent by its name, and the certificate that they see has the key of this folder. (When Stet issued a certificate for this agent, the answer is about that one, and the website is not asked.) Exit 1: it does not work, or nobody answers. The answer says what is wrong. Many hosts skip folders with a dot in front. On GitHub Pages an empty file `.nojekyll` helps.
4. Renew before 90 days are over: `stet agent start --renew`. Only the certificate changes, the list stays as it is (a `serial` in it is updated). After a change of the mandate on purpose add `--changed`.

```sh
stet agent start --renew
# exit 0
# shows "level": "self_declared"
```

Now everybody can run `stet agent verify agent:example.com/support-bot`. They read "The domain example.com confirms this agent. Stet did not check it." and get exit 1. Do not say "verified" or "certified" about it.

Your own check can use the domain in place of `--allow-self-declared`. Then the company stops the agent when it takes the entry out of the website: `stet act check … --cert .stet/agent/self-declared.json --accept domain-confirmed`.

For many agents of one domain write `agents.json` and run one command. A second run renews all of them, adds the new ones and takes out those that are not in the file any more. Use one `--state` folder for each domain, new or empty at the first run:

```sh
cat > agents.json <<'EOF'
{ "v": 1, "domain": "agents.example.com", "operator": "Example Inc", "by": "person:owner@example.com",
  "agents": [
    { "name": "north", "customer": "North Ltd", "actions": ["answer_questions"] },
    { "name": "south", "customer": "South Ltd", "actions": ["answer_questions", "refund"], "amount_actions": ["refund"],
      "limits": [{ "action": "refund", "max_per_action": "20.00", "max_per_day": "200.00", "currency": "USD" }] } ] }
EOF
stet agent bulk --from agents.json --state ../agent-keys --out ../agents-website
# exit 0
# shows "agents": 2
```

`--state` holds the private key of each agent. Never put it online or into git. `customer` is only what the operator says.

## 5. Name the build, and see when it changed

Optional for Verified, needed for Audited. The build is the model, the prompts, the tools and the MCP servers, each with an exact version.

```sh
mkdir prompts
echo "You answer questions of customers." > prompts/system.md
cat >> .stet/config.yml <<'EOF'
agent:
  build:
    model: { provider: anthropic, id: claude-sonnet-5-5-20261001 }
    prompts: [prompts/system.md]
    tools: [{ name: issue_refund, version: "1.0.0" }]
EOF
stet agent build --mandate mandate.json
# exit 0
stet agent init --id agent:example.com/support-bot --operator "Example Inc" --domain example.com --mandate mandate.json
# exit 0
# shows "build_material_sha256"
stet agent self-declare
# exit 0
```

After a change, `stet agent diff` says if the certificate still fits:

```sh
sed -i.bak 's/20261001/20261201/' .stet/config.yml && rm .stet/config.yml.bak
stet agent diff --enforce
# exit 3
# shows "verdict": "material"
```

`minor` (a prompt, at the level Verified): the certificate stays valid, and a test of the behaviour is due. `material` (model, tools, MCP servers, mandate): the certificate is no longer valid for this build. Order a new one before you deploy. Use `--enforce` in CI.

## 6. Renew

A certificate ends on its date, and on the last day of the mandate at the latest. Renew it before that day, and after each change of the mandate or of the model, tools or MCP servers:

1. When the mandate changed: the responsible person signs it again.
2. When the build is named: `stet agent build --mandate mandate.json`.
3. `stet agent init` with the same id, domain and folder key.
4. Send the two new files, or run `stet agent self-declare` again.

**The agent must go on while you wait?** Before you change `.stet/config.yml`, start it with the old build named: `STET_BUILD=<folder>/.stet/agent/builds/<agent.build.sha256 of the certificate>.json`. Else each call stops with `build_changed` until the new certificate is there. Then change the certificate, the agent and `STET_BUILD` in one step.

A key that was stolen gets no new certificate: make a new folder with `stet init`, then a new request. Else keep `.stet/keys/` and `.stet/receipts/`. A new key needs a new certificate, and a certificate that names a log which is gone fails with `head_missing`.

## Usual mistakes

- **`--domain` and the domain in `--id` differ.** Exit 2. Use one domain.
- **An alias as the model id, like `latest`.** `MODEL_NOT_PINNED`, exit 2. Name the version with its date.
- **`build.json is older than agent.build`.** Run `stet agent build` before `stet agent init`.
- **The mandate changed after `stet agent init`.** The certificate names the old one, and checks with `--cert` are denied. Do section 6.
- **You call a self-declared agent "certified by Stet".** It is not.
