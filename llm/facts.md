# Stet: facts

What it is for: keep Markdown facts checked and dated, so that an agent reads only facts that hold now.

A fact is a Markdown file. Stet writes a certificate into its front matter, the `stet:` block: the source, who checked it, when, and until when. Do not edit that block.

## 1. Set up a folder

```sh
mkdir my-facts && cd my-facts
printf 'Support answers from 9 to 17 UTC.\n' > hours-source.txt
printf '# Support hours\n\nSupport answers from 9 to 17 UTC.\n' > hours.md
stet init
# exit 0
stet renew
# exit 0
# shows "why": "no_cert"
# shows Then run: stet attest hours.md
```

`stet init` makes `.stet/` with the signing key and `.stet/AGENT_RULES.md`. Commit `.stet/` to git: the private key and other secret files are in its `.gitignore`. `stet renew` is the work queue. Each task has the file, the reason (`why`) and the next command (`next`).

## 2. Check a fact and write down what you saw

Open the source. Compare it with the file. Correct the file when it is wrong. Then attest:

```sh
stet attest hours.md --by agent:claude --result confirmed --source hours-source.txt --quote "from 9 to 17 UTC" --evidence "the source says 9 to 17 UTC" --subject support-hours --value "9-17 UTC"
# exit 0
# shows "status": "checked"
stet check
# exit 0
# shows "ok": true
```

- `--result`: `confirmed` (the text is right), `changed` (you corrected the text) or `refuted` (it is wrong and you cannot correct it; the fact is then withheld).
- `--source`: a URL or a file in the folder. The next attest keeps it.
- `--quote`: a short text that is in the source word for word. Stet then finds out when the source changes.
- **`confirmed` is your word. Stet checks only that the quote is in the source, not that the text of the fact says the same.** A fact with "8 to 16" and the quote "from 9 to 17" is accepted and served as valid. So read the text of the fact and the quote side by side before you attest.
- `--subject` and `--value`: optional. Two valid facts with one subject and different values are a `CONFLICT`.
- A low-risk fact is valid for 90 days, a high-risk one for 30 (`ttl_days` in `.stet/config.yml`).

## 3. Read facts

```sh
stet search "support" --agent agent:claude
# exit 0
# shows "file": "hours.md"
stet get hours.md --agent agent:claude
# exit 0
# shows "valid": true
stet value support-hours
# exit 0
# shows 9-17 UTC
```

`facts` has the valid facts, `withheld` the others, each with a `reason` and a `next`. The field `valid` is in each entry (`facts[0].valid`), not at the top of the answer. The exit code is 0 also when everything is withheld: look at `facts`. `stet search` counts how often the words of the question are in the path, the description and the text (also inside longer words, no synonyms); a fact with one of the words is enough, more words rank higher. When nothing comes back, try another word. Each read writes a signed receipt.

## 4. High-risk facts need a person

Files in `pricing/`, `policies/` and `legal/` are high risk (`risk.high_paths` in `.stet/config.yml`). For another file add `--risk high --owner person:<email>`.

```sh
mkdir pricing
printf '# Pro plan\n\nThe Pro plan has 5 seats.\n' > pricing/pro.md
printf 'Pro: 5 seats\n' > plans.txt
stet attest pricing/pro.md --by agent:claude --result confirmed --source plans.txt --evidence "plans.txt says 5 seats" --owner person:anna@example.com
# exit 0
# shows "status": "pending_sign"
stet get pricing/pro.md
# exit 0
# shows "reason": "needs_sign"
```

Stop here. Tell the person which file waits, and give these commands. The first two are needed once. The key stays outside the folder.

```sh
# PERSON ONLY: Anna makes her key, says who may sign, and signs the fact
stet person keygen --out ~/.stet-person
# exit 0
stet person add person:anna@example.com --pub ~/.stet-person/person.pub.pem
# exit 0
stet pin
# exit 0
stet sign pricing/pro.md --by person:anna@example.com --key ~/.stet-person/person.pem
# exit 0
# shows "status": "checked"
```

`stet pin` stores a hash of the list of signers and of the risk rules outside the folder. After a change of `.stet/people.yml` or of `risk.high_paths` no fact is served until a person looks at the change and runs `stet pin` again.

## 5. Find what is old

```sh
printf 'Support answers from 8 to 16 UTC.\n' > hours-source.txt
stet sources
# exit 1
# shows "status": "quote_missing"
stet renew --sources
# exit 0
# shows "why": "source_changed"
```

Correct only the text below the front matter, and leave the `stet:` block as it is. Who writes the whole file again without that block gets `no_cert` in place of `changed`, and the source, the subject and the value are gone. Then attest with `changed`:

```sh
sed -i.bak 's/from 9 to 17 UTC\.$/from 8 to 16 UTC./' hours.md && rm hours.md.bak
stet renew
# exit 0
# shows "why": "changed"
stet attest hours.md --by agent:claude --result changed --source hours-source.txt --quote "from 8 to 16 UTC" --evidence "the source now says 8 to 16 UTC" --subject support-hours --value "8-16 UTC"
# exit 0
stet check --strict
# exit 0
stet receipts verify
# exit 0
# shows "ok": true
```

Run `stet renew --sources` on a schedule and `stet check --strict` in CI. `stet check` exits 1 when a fact has an error. With `--strict` a file without a certificate is an error too.

## 6. Serve the facts over MCP

Put this into the MCP configuration of Claude Code, Cursor or Codex:

```json
{ "mcpServers": { "stet": { "command": "npx", "args": ["-y", "@stetdev/stet@latest", "mcp", "--root", "/path/to/my-facts"] } } }
```

Tools: `stet_search`, `stet_get`, `stet_check`, `stet_renew_queue`, `stet_attest`, `stet_receipts`, `stet_fetch`, `stet_agent_verify`, `stet_deal_offer`, `stet_deal_accept`, `stet_deal_verify`. No tool signs for a person.

## 7. Publish facts for other companies

A person decides which facts are public:

```sh
# PERSON ONLY: the owner of the facts marks one fact as public
sed -i.bak 's/^stet:/stet:\n  public: true/' hours.md && rm hours.md.bak
```

```sh
stet publish --origin example.com --out site
# exit 0
# shows "hours.md"
stet publish --origin example.com --out site --headers
# exit 0
```

Copy the files in `site/` to the web server, so that `https://example.com/.well-known/stet.json` answers. `skipped` names each public fact that did not go out, with the reason. Publish again after each change and before `valid_until`.

## 8. Read the facts of another company

```sh
# NOT RUN IN THE TEST: it reads the web page of another company
stet fetch example.com
```

Exit 0: use only the facts in `facts`. Exit 1 or 2, or `"ok": false`: you know nothing about them. Do not guess, and do not scrape instead. The first key of a domain is kept. A new key gives `key_changed`: a person asks the company, then runs the command again with `--accept-new-key`.

## Usual mistakes

- **Evidence without a look at the source.** `--evidence` says what you saw. Open the source first.
- **A quote that is not word for word.** `the quote is not in the source`, exit 2. Copy the text from the source.
- **A wrong path in `--source`.** Exit 0, with a text in `warnings`: `there is no file …`. Correct the path and attest again. Then run `stet sources`: the fact must be `unchanged`. `not_checkable` or `no_fingerprint` means that Stet did not read the source.
- **The text changed after the check.** `CHANGED`. Compare the new text with the source and attest again.
- **Exit 0 from `stet get` read as "the fact is true".** Look at `facts` and `withheld`.
- **`--risk low` to avoid the signature.** `RISK_DOWNGRADE`, exit 2. Only a person can lower the risk.
