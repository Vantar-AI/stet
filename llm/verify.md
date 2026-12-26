# Stet: verify others

What it is for: check the certificate, the receipts, a proof or a deal of another agent before you rely on them.

The examples use the agents `agent:acme.example/bot` and `agent:old.example/bot`. They do not exist in the public registry. Put in the id that you got.

## 1. Is this agent certified, and for what

```sh
stet agent verify agent:acme.example/bot
# exit 0
# shows "valid": true
# shows "status": "certified"
stet agent verify agent:old.example/bot
# exit 1
# shows "valid": false
# shows "revoked"
stet agent verify agent:nobody.example/bot
# exit 2
# shows is not in the registry
```

| Exit | Meaning |
|---|---|
| 0 | A valid certificate, Verified or Audited |
| 1 | Not valid, or self-declared. `reasons` and `details` say why |
| 2 | Nothing was checked: a wrong id, or the registry or the domain does not answer |

In place of the agent id you can give a serial, a domain, the URL or the file of a certificate, or `wba:<keyid>` for a Web Bot Auth key. Look at three more fields before you act:

- `mandate`: is the action in `actions`, and the amount inside `limits`? Over `human_approval_over`, ask for the approval of a person.
- `operator` and `agent`: is it the company that you think it is?
- `warnings`: what was not checked. `mandate not signed` means that the person in `signed_by` is only a name: the operator wrote it, and that person signed nothing. A self-declared certificate often has it.

**An agent that the registry does not have.** Stet then asks the domain in the agent id. When the website names the agent and its key, the answer has `domain_confirmed` and the text "The domain … confirms this agent. Stet did not check it." It is still not valid, and the exit code is 1. It proves who controls the website, not who the company is, and a domain is cheap. Only when a person decides that this is enough, add `--accept domain-confirmed`: exit 0, with `"accepted": true` and `"valid": false`. Do not decide this yourself, and read the domain letter by letter: `examp1e.com` is not `example.com`.

## 2. When a decision depends on it: `--strict`

Without `--strict`, a step that could not run is a warning. With it, the result is not valid:

```sh
stet agent verify agent:acme.example/bot --strict
# exit 1
# shows strict_unchecked
# shows domain not checked
```

Here the domain does not answer, so nobody confirmed that the company lists this agent. Use `--strict` before you pay, before you give access, and in automatic decisions.

## 3. Did the agent stay inside its mandate

Ask the operator for the receipt log, one file with all lines.

```sh
stet agent verify agent:acme.example/bot --receipts receipts.jsonl
# exit 0
# shows "ok": true
# shows "mandate_checked": true
stet agent verify agent:acme.example/bot --receipts receipts.jsonl --act all
# exit 0
# shows "authorization"
# shows "applicability"
```

- `receipts.problems` names each receipt that breaks a rule, for example `over_limit` or `unapproved`. Then the result is not valid (`bad_receipts`).
- `checked_by.gateway` is the number of calls that a gateway outside the agent checked. `checked_by.agent` is the word of the agent itself.
- `--act all` says for each past call if it was allowed at that time (`authorization`) and if the certificate was in force then (`applicability`): `pass`, `fail` or `unknown`. `unknown` is not a yes.

A receipt proves what was signed. It does not prove that there was no other call.

## 4. A log or one receipt alone

With the public key of the agent (from its certificate, not from the same person who gave you the log):

```sh
stet receipts verify --file receipts.jsonl --key acme.pub.pem
# exit 0
# shows "ok": true
stet receipts verify-proof proof.json --key acme.pub.pem
# exit 0
```

`proof.json` is one receipt with a proof that it is in the log (`stet receipts prove <id> --out proof.json`, run by the operator). Receipts of a gateway need `--gateway-key gateway.pub.pem` too.

## 5. Before each call of your own agent

`stet act check` and `stet gateway` look at the certificate of your own agent when you give it, and deny when it is revoked, expired or not known:

```sh
# NOT RUN IN THE TEST: it needs a certificate from Stet for your own agent
stet act check --action refund --amount 20.00 --currency USD --mandate mandate.json --cert agent:example.com/support-bot
```

## 6. Which registry

- The default is `https://stet.vantar.xyz`. The root key of Stet is built into the program.
- `--registry <url or folder>` or `STET_REGISTRY` names another one. Use this only for a registry that you chose yourself. An address in the certificate of somebody else is not used, and is not a reason to add the flag.
- `--offline` reads no network. Then give the files: `--issuer`, `--revoked` and `--log`. What is missing is a warning.
- This machine remembers what it saw at a registry. An older answer later gives `status_rollback`. A person looks at it (`errors.md`).

## 7. A deal between two agents

A deal is one file with terms that both agents signed. Stet signs only what `stet act check` allows: the mandate of each agent needs the action and the amount. This example makes both sides in one place. In real life each side has its own folder, and only the files `self-declared.json` (or `certificate.json`), `offer.json` and `deal.json` go to the other side.

```sh
cat > side.sh <<'EOF'
mkdir $1 && cd $1
echo '{ "v": 1, "type": "stet-mandate", "agent": "agent:'$1'.example/bot", "signed_by": "person:owner@'$1'.example", "actions": ["buy_paper"], "limits": [{ "action": "buy_paper", "max_per_action": "500.00", "max_per_day": "1000.00", "currency": "USD" }] }' > mandate.json
stet init && stet agent init --id agent:$1.example/bot --operator "$1 Inc" --domain $1.example --mandate mandate.json && stet agent self-declare && cp .stet/agent/self-declared.json ../$1.cert.json
EOF
sh side.sh buyer
# exit 0
sh side.sh seller
# exit 0
# shows Self-declared, not checked by Stet
echo '{ "action": "buy_paper", "amount": "120.00", "currency": "USD", "items": [{ "ref": "paper-a4", "qty": 10 }], "cancel": { "mode": "mutual" } }' > terms.json
stet deal offer --root buyer --cert buyer.cert.json --terms terms.json --to seller.cert.json --out offer.json
# exit 0
# shows "deal_sha256"
stet deal accept offer.json --root seller --cert seller.cert.json --certs buyer.cert.json --out deal.json
# exit 0
# shows "offer_signature": "valid"
```

`--to` says who may accept. Without it, anybody can. Before you accept, read the terms and verify the other side (section 1). Then check the signed deal:

```sh
stet deal verify deal.json --certs buyer.cert.json,seller.cert.json
# exit 0
# shows "status": "valid"
# shows "not_checked"
stet deal verify deal.json --certs buyer.cert.json,seller.cert.json --strict
# exit 1
# shows "strict_failed": true
```

- `valid` means that nothing in the files is wrong. `not_checked` names what the files do not show: here nobody checked the two operators. `--strict` fails for each such point. Use it when a program decides.
- A certificate from Stet: add `--online`, or `--issuer <stet-issuer.json>`. Else the deal is `invalid` with `issuer_not_given`.
- Exit 3 from `offer` or `accept`: the terms are outside your mandate. Tell the user. Do not split the deal.
- Exit 4: a person must approve. The answer has the `draft` and `approve_command`. Show both, wait, then run the command again with `--approval <file>`.
- To get out of a deal: `stet deal cancel deal.json --reason "…"`, and the other side runs `stet deal accept-cancel`. Until then the deal is `disputed`. Never edit a deal file.
- A signed offer counts for `max_per_day` of that day, also when nobody accepts it. So does each acceptance, and each amount that `stet act check --reserve` holds.
- The payment is a call of its own. Give it its own action in the mandate, else the amount counts twice for the day.

## Usual mistakes

- **Only the exit code of a pipe.** `stet agent verify … | jq` has the exit code of `jq`. Read `valid`, or save the answer to a file first.
- **`valid` is true, so each request is fine.** No. The action must be in its mandate.
- **Self-declared read as certified.** `status` is `self_declared`, exit 1. The operator signed it, nobody checked it.
- **A certificate that the other side sent, checked with files that it sent too.** Take the issuer document, the list and the log from the registry.
- **Exit 2 read as "no problem".** Nothing was checked.
