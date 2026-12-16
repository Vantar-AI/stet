# Stet certificate spec v0.4

Stet Standard. (c) Vantar Group LLC. You may implement this format. 'Stet' and 'Stet Certified' are trademarks of Vantar Group LLC.

A **fact file** is any Markdown file. Its **certificate** is a `stet:` block in the YAML frontmatter. Other frontmatter keys are left alone.

```yaml
---
title: Pro plan price
stet:
  status: checked            # checked | unconfirmed | pending_sign
  source: https://example.com/pricing   # URL or path the fact can be checked against
  checked_by: agent:claude   # agent:<id> or person:<id>
  checked_on: 2026-11-30     # YYYY-MM-DD
  expires: 2026-12-30        # YYYY-MM-DD, the certificate is invalid after this day
  risk: high                 # low (default) | high
  owner: anna@example.com    # who signs high-risk facts
  subject: pro-plan-price    # optional: facts with the same subject must agree
  value: USD 49 per month    # optional: compared across facts with the same subject
  superseded_by: pricing-2027.md   # optional: never serve this fact, serve that one
  note: "confirmed: matched the live pricing page"
  public: true               # optional: include in `stet publish` (only when valid)
  content_sha256: 9f2c…      # written by attest/sign: sha256 of the fact text that was checked
  source_sha256: 41ab…       # written by attest: sha256 of the source text (URL or file) at check time
  source_quote: "USD 49 per month"   # optional (--quote): text that must still be in the source
  signature: MEUC…==         # written by sign --key: the person's own Ed25519 signature (see "Who may sign")
---
Pro plan: USD 49 per month.
```

## Validity

A fact is **valid** on day D when all of these hold:

1. it has a certificate and no `superseded_by`
2. `status` is `checked`
3. `source` is set
4. `expires` is set and `expires >= D`
5. if `risk: high`, `checked_by` is a `person:`
6. if `content_sha256` is set, it equals the sha256 of the fact text (line endings normalized to `\n`, outer whitespace trimmed). Editing the text after the check makes the fact invalid with reason `changed`. Frontmatter edits (tags, titles) do not.
7. if the folder has `.stet/people.yml` and the fact is `risk: high` with a `person:` in `checked_by`: `signature` verifies with that person's listed key (see [Who may sign](#who-may-sign)). Otherwise the reason is `bad_signer`.
8. if `risk: high`, `content_sha256` is set. Otherwise the reason is `no_hash` (since 0.7).
9. if the path matches `risk.high_paths` in `.stet/config.yml` (globs such as `pricing/**`), the fact says `risk: high`. Otherwise the reason is `risk_policy`. A hand edit to `risk: low` cannot remove the need for a person.
10. if the signing policy is pinned (see [Pinned policy](#pinned-policy)), it is unchanged. Otherwise every fact in the folder is invalid with reason `policy_changed`.

Everything else is invalid, with one reason: `no_cert`, `superseded`, `unconfirmed`, `no_source`, `no_expiry`, `expired`, `needs_sign`, `changed`, `bad_signer`, `no_hash`, `risk_policy`, `policy_changed`.

Dates must be real calendar days (`2026-02-30` is not a date). Only a person can lower a fact from `high` to `low` risk (with `people.yml`: with their key); an agent gets `RISK_DOWNGRADE`.

All dates are UTC days (`YYYY-MM-DD`). "Today" is the current UTC date, so every machine agrees on the day a fact expires.

When a folder is read as a whole (`search`, `get`, MCP, `publish`), one more rule applies: a fact that is valid on its own but has the same `subject` and a different `value` than another valid fact is withheld with reason `conflict`. The agent cannot know which of the two is right. Resolve it with `superseded_by` or by marking one `unconfirmed`.

## Who may set what

| Action | Who | Result |
|---|---|---|
| `attest --result confirmed\|changed` | agent or person | low risk: `checked`, expires in `ttl_days.low` (90). High risk by an agent: `pending_sign`. |
| `attest --result refuted` | agent or person | `unconfirmed`, expiry unchanged |
| `sign` | person only | `checked`, expires in `ttl_days.high` (30) for high risk |

Evidence is required for every attest. A source is required unless the result is `refuted`.

## Who may sign

Without a people file, `stet sign --by person:<id>` would be a claim: anyone who can write to the folder can type any name. Since 0.19 `stet sign` refuses then (`NEEDS_PEOPLE`, exit 2). `--unkeyed` still signs with a typed name, for one person's notes, and `stet check` warns `UNKEYED_SIGN` on each such fact.

With `.stet/people.yml`, each person who may sign has an Ed25519 key:

```bash
stet person keygen --out ~/.stet-person          # private key stays outside the fact folder
stet person add person:anna@acme.com --pub ~/.stet-person/person.pub.pem
stet sign pricing/pro-plan.md --by person:anna@acme.com --key ~/.stet-person/person.pem
```

```yaml
# .stet/people.yml: review every change to this file like code
people:
  - id: person:anna@acme.com
    key: |
      -----BEGIN PUBLIC KEY-----
      …
```

- `sign` then requires `--key` (or `--key -` for stdin), and the key must be the one listed for `--by`.
- The signature covers `{ v: 1, type: "stet-sign", file, by, on, expires, risk, source, content_sha256, subject, value }` (canonical JSON, Ed25519, as in [RECEIPTS.md](RECEIPTS.md#signature)). Changing any of these by hand, or the text, breaks it.
- A person who attests a high-risk fact without `--key` gets `pending_sign`, the same as an agent. An agent attest removes an old signature.
- Low-risk facts and agent ids are not affected.
- High-risk facts signed before the file existed become `bad_signer` until their person signs again with a key. `stet check` lists them with the command.
- Who may add people: whoever may merge changes to `people.yml`. Protect it with code owners or branch rules. Stet does not decide who your signers are. It makes the signature checkable.

### Pinned policy

`people.yml` lives in the folder, so someone who can write to the folder could delete it, and unsigned facts would count again. The pin stops that. It is the sha256 of `people.yml` plus `risk.high_paths`, kept **outside** the folder:

- `stet person add` writes it, and `stet pin` writes it after a person reviewed a change. File: `$STET_STATE_DIR` (default `~/.local/state/stet`)`/pins/<folder id>.json`. The folder id is the hash of the folder's public key.
- On a server or in CI, set `STET_POLICY_SHA256` (for example as a secret). It wins over the file.
- When the policy differs from the pin, nothing is served (`policy_changed`) until a person runs `stet pin` again or restores the file.

Without a pin and without the variable, nothing changes (as before 0.7).

## Receipts

Every read through `stet get`, `stet search` or MCP, and every attest or sign, appends one line to `.stet/receipts/YYYY-MM-DD.jsonl`:

```json
{"v":1,"id":"…","ts":"2026-11-30T10:00:00Z","kind":"read","agent":"agent:claude-code","tool":"search","query":"pro price",
 "facts":[{"file":"pricing.md","sha256":"…","valid":true,"expires":"2026-12-30","checked_by":"person:anna@example.com"}],
 "prev":"<sha256 of previous line>","sig":"<ed25519, base64>"}
```

- `facts` lists what was served, with the content hash at that moment.
- `prev` chains the lines, so a deleted or edited line breaks the chain.
- `sig` is Ed25519 over the canonical JSON (sorted keys) of all other fields. The key lives in `.stet/keys/`. Commit `public.pem`, never `private.pem`.
- `stet receipts verify` checks every signature and the chain. `stet receipts verify --file x.jsonl --key public.pem` checks someone else's log.
- Optional `mandate` (id or URI of the permission the agent acted under) and `mandate_sha256` (when the mandate is a local file). Set with `--mandate` or `STET_MANDATE`.

The full receipt format, signing rules and test vectors for other implementations are in [RECEIPTS.md](RECEIPTS.md).

## Public facts (`.well-known/stet.json`)

A company can publish facts for other companies' agents. Only facts with `public: true` and a valid certificate are published.

```bash
stet publish --origin acme.com --out ./site      # writes ./site/.well-known/stet.json
stet fetch acme.com                               # GET https://acme.com/.well-known/stet.json
```

```json
{"v":1,"origin":"acme.com","published":"2026-12-01T10:00:00Z","key":"<Ed25519 SPKI PEM>",
 "facts":[{"path":"pricing/pro-plan.md","title":"Pro plan price","subject":"pro-plan-price","value":"USD 49 per month",
           "content":"Pro plan: USD 49 per month.","sha256":"<sha256 of content>","cert":{"status":"checked","…":"…"}}],
 "sig":"<ed25519 over the canonical JSON of all other fields>"}
```

`stet publish` also writes:

- `stet-head.html`: `<link rel="stet-facts" href="/.well-known/stet.json">` plus one `<script type="application/ld+json">` per public fact that has a `jsonld:` frontmatter object (schema.org). An `Offer` gets `priceValidUntil` = the certificate's `expires`. Put it in the `<head>` of every page.
- one line in `llms.txt`, if the output folder has one.
- with `--headers`, a `_headers` block (Cloudflare Pages / Netlify): `Cache-Control` until the first fact expires (max one day), `Access-Control-Allow-Origin: *`, and a `Link: </.well-known/stet.json>; rel="stet-facts"` header on every page.

The document carries `valid_until` (the earliest expiry): publish again before that day.

`stet fetch` accepts a domain, the `stet.json` URL, or any page of the site: it follows `rel="stet-facts"` from the HTML or the `Link` header, same origin only.

Site builds read values from checked facts with `stet value <subject>`: it prints the value of the one valid fact with that subject and exits 1 when there is none or a conflict. Then the page, the docs and the agents all show the same checked value.

People in published certificates: by default (`publish.people: pseudonym`) `checked_by` of a person becomes a stable pseudonym `person:anon-<16 hex>` (a keyed hash only this folder can compute), and `owner`, `note` and `signature` are left out. Readers still see that a person signed a high-risk fact. Set `publish.people: show` to publish names.

`stet fetch` accepts the document only when the signature is valid, every `sha256` matches its `content`, and `origin` equals the host it was fetched from. Then it applies the validity rule again for today, so a fact that expired after publishing is withheld. Trust in the key comes from serving it over HTTPS on the company's own domain. Pin a key with `--key public.pem`. Without `--key`, Stet keeps the first key seen per origin (`known-origins.json` in the state folder, like SSH `known_hosts`) and refuses a different key later (`key_changed`) until `--accept-new-key`.

Fetch limits (since 0.7): https only (plain http only for localhost), at most 2 MB, no redirects. Through MCP, where the agent picks the target, addresses that resolve to loopback, private, link-local or cloud metadata ranges are refused.

A source that is not an `https://` URL (a file path, an internal wiki) is published as `internal`, without its quote.

## Keeping certificates fresh

A certificate needs a new check when one of these happens. Stet notices each one:

| Trigger | How Stet notices | What the agent gets |
|---|---|---|
| Time | `expires` passes; `EXPIRING` 7 days before | `stet renew` queue, `stet brief` |
| Read | an invalid fact is requested | withheld, with `reason` and the exact `next` step |
| Edit | `content_sha256` no longer matches the text | `CHANGED`, reason `changed` |
| Source change | `stet sources` re-reads URL/file sources: `source_quote` missing, or `source_sha256` differs | `quote_missing` / `changed`; `stet renew --sources` puts them first |
| High risk | a person has not signed | `NEEDS_SIGN`, `stet report` lists owner and command |

For web pages, prefer `--quote`: the hash of a whole page changes with every unrelated edit, the quote only when the fact does. Source text = HTML without scripts, styles and tags, whitespace collapsed.

`stet init` writes `.stet/AGENT_RULES.md` (with `--agents-file`, also into your `AGENTS.md` or `CLAUDE.md`), so any agent knows the workflow.

## Checks (`stet check`)

| Code | Level | Meaning |
|---|---|---|
| NO_CERT | info (error with `--strict`) | nobody has checked this fact |
| BAD_FRONTMATTER / BAD_CERT | error | YAML or certificate does not parse |
| EXPIRED / NO_EXPIRY / NO_SOURCE | error | cannot be trusted |
| NEEDS_SIGN | error | high risk, no person signed |
| CONFLICT | error | same `subject`, different `value`, both valid |
| SUPERSEDED_TARGET_MISSING | error | `superseded_by` points nowhere |
| EXPIRING | warn | expires within `expiring_days` (7) |
| UNCONFIRMED | warn | marked unconfirmed |
| CHANGED | error | the text changed after it was checked (`content_sha256`) |
| STALE_MARKER | warn | text says SUPERSEDED/OUTDATED/DEPRECATED but the certificate is valid |
| UNKEYED_SIGN | warn | a high-risk fact signed by a `person:` while the folder has no `.stet/people.yml` (`stet sign --unkeyed`) |
| NO_FACTS | warn | no Markdown file in the folder |
| NONE_VALID | warn | facts exist, but none has a valid certificate |
