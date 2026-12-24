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
  meta_sha256: 77d0…         # since 0.24, written by attest/sign when the fact has a `title` or `jsonld`: sha256 over both (see Public facts)
  meta_signature: q1Zx…==    # since 0.24, written by sign --key: the same person's signature over meta_sha256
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
6. if `content_sha256` is set, it equals the sha256 of the fact text (line endings normalized to `\n`, outer whitespace trimmed). Editing the text after the check makes the fact invalid with reason `changed`. Frontmatter edits (tags, titles) do not; for `title` and `jsonld` see [Public facts](#public-facts-well-knownstetjson).
7. if the folder has `.stet/people.yml` and the fact is `risk: high` with a `person:` in `checked_by`: `signature` verifies with that person's listed key (see [Who may sign](#who-may-sign)). Otherwise the reason is `bad_signer`.
8. if `risk: high`, `content_sha256` is set. Otherwise the reason is `no_hash` (since 0.7).
9. if the path matches `risk.high_paths` in `.stet/config.yml` (globs such as `pricing/**`), the fact says `risk: high`. Otherwise the reason is `risk_policy`. The path is the real one on the disk and also the name the caller asked for: one match is enough (a link in `pricing/` to a file elsewhere). Globs tell upper and lower case apart. A hand edit to `risk: low` cannot remove the need for a person.
10. if the signing policy is pinned (see [Pinned policy](#pinned-policy)), it is unchanged. Otherwise every fact in the folder is invalid with reason `policy_changed`.

Everything else is invalid, with one reason: `no_cert`, `superseded`, `unconfirmed`, `no_source`, `no_expiry`, `expired`, `needs_sign`, `changed`, `bad_signer`, `no_hash`, `risk_policy`, `policy_changed`.

Dates must be real calendar days (`2026-02-30` is not a date). Only a person listed in `people.yml` can lower a fact from `high` to `low` risk, with their key; an agent gets `RISK_DOWNGRADE`, and a folder without `people.yml` `NEEDS_PEOPLE`. A `stet:` block that does not parse keeps its high risk.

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

- `sign` then requires `--key` (or `--key -` for stdin, or since 0.25 `--sign-cmd <cmd>`, a device: [AGENT-CERT.md](AGENT-CERT.md#where-the-root-key-lives-since-020) has the protocol), and the key must be the one listed for `--by`.
- The signature covers `{ v: 1, type: "stet-sign", file, by, on, expires, risk, source, content_sha256, subject, value }` (canonical JSON, Ed25519, as in [RECEIPTS.md](RECEIPTS.md#signature)). Changing any of these by hand, or the text, breaks it.
- A person who attests a high-risk fact without `--key` gets `pending_sign`, the same as an agent. An agent attest removes an old signature.
- Low-risk facts and agent ids are not affected.
- High-risk facts signed before the file existed become `bad_signer` until their person signs again with a key. `stet check` lists them with the command.
- Who may add people: whoever may merge changes to `people.yml`. Protect it with code owners or branch rules. Stet does not decide who your signers are. It makes the signature checkable.

### When people change (since 0.25)

```yaml
# .stet/people.yml, after stet person replace, leave and revoke
people:                       # who may sign now
  - id: person:anna@acme.com
    key: …
former:                       # keys that sign nothing new
  - id: person:anna@acme.com
    key: …
    since: 2026-12-24
    why: new_key              # or: left
    signatures: [<sha256>]    # the signatures that still count
revoked:                      # keys that never count, wherever they stand
  - id: person:joe@acme.com
    key_sha256: <sha256 of the public key, SPKI DER>
    since: 2026-12-24
```

- A signature by a former key counts only when `sha256(signature + "\n" + meta_signature)` (base64 text, an empty string when there is none) is in `signatures`. The dates in a signature are written by its signer, so "signed before the person left" proves nothing.
- `stet person replace` and `stet person leave` show the facts first, with a code. `--confirm <code>` does exactly that change: when a fact or the file changed since then, nothing is written.
- `stet person revoke` works at once: every key of the person stops, also a former one, and what it signed is `bad_signer`. The key cannot be added again.
- One key stands for one person. A private key is refused as `--pub`, and a people file with one in it serves nothing.
- In this folder a revoked key approves no call, also when a mandate still lists it. Another gateway, or a copy without this people file, does not know that.
- A former key signs no mandate, and approves no call by the people file. A mandate names people itself (`signed_by`, `approvers`), so it needs a new version when they change.
- `stet person add` refuses another key for a person who is listed (up to 0.24 it took the place of the old one, and all that the person signed failed).
- Stet before 0.25 reads only `people`: there, what a former key signed is `bad_signer`. When 0.24 changes the file it drops the other two lists.

### A key with a password (since 0.25)

`stet person keygen` on a terminal, and `stet person lock`, write `-----BEGIN STET ENCRYPTED PRIVATE KEY-----`: base64 of a JSON object with the public key, a salt, and the PKCS#8 PEM under AES-256-GCM. The key for it comes from the password (Unicode NFKC, 12 characters or more) with scrypt, N 131072, r 8, p 1. The open fields are authenticated. The password is read from the terminal only. Before the question Stet writes the whole text and each point that the signature covers to the same terminal, uncut. It signs the bytes that it showed: a fact or a mandate that changed in between is refused.

### Pinned policy

`people.yml` lives in the folder, so someone who can write to the folder could delete it, and unsigned facts would count again. The pin stops that. It is the sha256 of `people.yml` plus `risk.high_paths`, kept **outside** the folder:

- `stet person add` writes it (not while the policy is changed), and `stet pin` writes it after a person reviewed a change. File: `$STET_STATE_DIR` (default `~/.local/state/stet`)`/pins/<sha256 of the folder's real path>.json`, with the path and the key the folder had. Nothing in the folder can turn the pin off. (Up to 0.23 the file name was the hash of the folder's public key; these files still count and move at the first receipt.)
- On a server or in CI, set `STET_POLICY_SHA256` (for example as a secret). It wins over the file.
- When the policy differs from the pin, nothing is served (`policy_changed`) until a person runs `stet pin` again or restores the file.
- When a pinned path has another folder key, or none (`key_changed`: the folder was deleted and made new, restored without `private.pem`, or its keys were replaced), nothing is served and no new key is made. Put the old key files back, or run `stet pin --root <folder>`: it makes a missing key and pins the folder as it is.
- A moved folder keeps its pin. A copy with `private.pem` has the pin of the first folder. A clone without `private.pem` gets a new key and must still match the pin, but it counts as not pinned until a person runs `stet pin` there: anyone can copy a public key.
- In CI, use one `STET_STATE_DIR` per job (for example `$RUNNER_TEMP/stet-state`): a kept state folder with a new checkout at the same path counts as another folder key.

Without a pin and without the variable, nothing is enforced. `stet check`, `stet report`, `stet mcp` and `stet gateway` warn (`unpinned`) when the folder has a `people.yml` or `require_signature: true`. Set `STET_REQUIRE_PIN=1` outside the folder to serve nothing without a pin.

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

`stet fetch` accepts a domain, the `stet.json` URL, or any page of the site: it follows `rel="stet-facts"` from the HTML or the `Link` header, same origin only. Since 0.24 only `/.well-known/stet.json` speaks for a host, also as the goal of that link, because other paths can belong to other people (a user's page, an upload). A document at another path (a project page such as `user.github.io/project/`) is read only with the publisher's key: `stet fetch <url> --key <pem>`; it sets no pin.

Site builds read values from checked facts with `stet value <subject>`: it prints the value of the one valid fact with that subject and exits 1 when there is none or a conflict. Then the page, the docs and the agents all show the same checked value.

People in published certificates: by default (`publish.people: pseudonym`) `checked_by` of a person becomes a stable pseudonym `person:anon-<16 hex>` (a keyed hash only this folder can compute), and `owner`, `note` and `signature` are left out. Readers still see that a person signed a high-risk fact. Set `publish.people: show` to publish names.

`stet fetch` accepts the document only when the signature is valid, every `sha256` matches its `content`, and `origin` equals the host it was fetched from. Then it applies the validity rule again for today, so a fact that expired after publishing is withheld. Trust in the key comes from serving it over HTTPS on the company's own domain. Pin a key with `--key public.pem`. Without `--key`, Stet keeps the first key seen per origin (`known-origins.json` in the state folder, like SSH `known_hosts`) and refuses a different key later (`key_changed`) until `--accept-new-key`.

Since 0.24 Stet also keeps the `published` of the last 16 documents per origin and key, each with the time when it saw that document first (`origins-seen.json` in the state folder). A document is refused (`rollback`) when a newer one was first seen more than 24 hours ago. Before that it is served with the warning `older_copy`, because a cache may keep the old one for a day. A machine that never saw the newer document cannot know. A `published` more than 5 minutes in the future (`future_published`) or without the form of an ISO UTC time (`bad_published`) is refused and not kept. A document past its `valid_until` is served with the warning `past_valid_until`: each fact in it is still checked on its own.

Size (since 0.24): at most 2,000 facts, each with a path of at most 1,024 characters (`too_many_facts`, `bad_fact`); `stet publish` refuses more. The answer names at most 20 problems. The receipt of a document that does not verify holds only its URL, its hash and the first problem; when the receipt of a good one does not fit into one line (1 MB), nothing is served.

Fetch limits (since 0.7): https only (plain http only for localhost), at most 2 MB, no redirects. Through MCP, where the agent picks the target, only public addresses are read; loopback, private, link-local and cloud metadata ranges are refused, since 0.24 also the addresses of the machine itself and of its network, and the connection goes to the address that was checked. The answer to the agent does not say why an address was not read.

Sources in published certificates (since 0.24): the address goes out only for an `https://` page of the origin, of `www.<origin>`, or of a host listed in `publish.sources` in `.stet/config.yml` (exact names, such as `[docs.example.com]`), without user name, query and fragment. When a user name or a query was cut off, `source_quote` and `source_sha256` stay home. Every other source (another company's page, a file path, an internal wiki) is published as `internal`, without its quote and hash. `stet publish` prints each address that it gives out. No reader needs them to judge a fact. Before 0.24 every `https://` address went out as it was.

Title and `jsonld` (since 0.24): they stand in the frontmatter, outside `content_sha256`. `stet attest` and `stet sign` store `meta_sha256`, the sha256 of the canonical JSON of `{ jsonld, title }` (what is there). `stet sign --key` also stores `meta_signature`: the person's Ed25519 signature over the canonical JSON of `{ v: 1, type: "stet-sign-meta", file, meta_sha256, signature }`. Neither field changes the validity of the fact, and a Stet before 0.24 ignores them. They stay in the folder.

| Title or `jsonld` | The fact is published |
|---|---|
| as they were checked (high risk with `people.yml`: and signed) | with them |
| changed after the check, or the signature does not fit | without them |
| no `meta_sha256` (checked before 0.24, or added later), high risk | without them |
| the same, low risk | with them, and a warning |

`stet publish` names each such fact under `meta`, with the command that repairs it (`stet sign` or `stet attest`). `stet sign` shows the title and the `jsonld` before it signs them, with a warning when they are not what the last check covers.

`public` is not part of any signature. `stet sign` says when it is set, but whoever can write in the folder can set it later, and then `stet publish` publishes the signed fact. Review a change of `public` like code, and look at the list that `stet publish` prints.

## Keeping certificates fresh

A certificate needs a new check when one of these happens. Stet notices each one:

| Trigger | How Stet notices | What the agent gets |
|---|---|---|
| Time | `expires` passes; `EXPIRING` 7 days before | `stet renew` queue, `stet brief` |
| Read | an invalid fact is requested | withheld, with `reason` and the exact `next` step |
| Edit | `content_sha256` no longer matches the text | `CHANGED`, reason `changed` |
| Source change | `stet sources` re-reads the sources it may read (below): `source_quote` missing, or `source_sha256` differs | `quote_missing` / `changed`; `stet renew --sources` puts them first |
| High risk | a person has not signed | `NEEDS_SIGN`, `stet report` lists owner and command |

For web pages, prefer `--quote`: the hash of a whole page changes with every unrelated edit, the quote only when the fact does. Source text = HTML without scripts, styles and tags, whitespace collapsed.

Which sources Stet reads (since 0.24; before, every file and every address):

| Who names the source | Files | Web pages |
|---|---|---|
| a person: `stet attest --source` | every file the person can read | every address |
| a fact: `stet sources`, `stet renew --sources` | inside the fact folder | public addresses; the rest, and a name that does not resolve, is `not_read` |
| the same with `--local-sources` (only for a folder whose writers you trust) | every file | every address |
| an agent: `stet_attest` over MCP | the fact files of the folder | public addresses |

- A page may have 5 MB, a source file 50 MB.
- Over MCP a source that is not read gives one answer, whatever the reason is. The attest goes on with a note and without a fingerprint; with a `quote` it is refused, because nobody checked the quote.
- A fact file over 2 MB is not read as a fact: `UNREADABLE` in `stet check`, `unreadable` under `withheld` in a search. The other files go on.
- At the command line a source that cannot be read (too large, HTTP error) gives a note. The fingerprint of the same source stays; for a new source there is none, and `stet sources` says why.
- The machine's own addresses are not public here, also when they are global ones (IPv6, a server in a data centre): a service on such an address can be meant for this machine only. So Stet on the server that serves your website does not read that website over MCP, in `stet sources` or as evidence. A person reads it at the command line: `stet attest --source <url>`, `stet sources --local-sources`, `stet fetch <domain>`; evidence comes from files (`--evidence <dir>`, `--evidence-keys <file>`). Or run Stet on another machine. The same goes for public hosts of other people in the subnet that a provider put your server in, or in a shared /64: refused over MCP, not limited for `stet attest` at the command line and with `--local-sources`.
- "Public" is judged for every address that the name has, and Stet connects to the address that it judged. Node uses no proxy for these reads, and Bun asks the proxy of the environment for the IP address. On a machine that reaches the web only through a proxy, such a read fails and the message names the proxy variable. On Bun, `https` on another port than 443 is refused for these reads.

`stet init` writes `.stet/AGENT_RULES.md` (with `--agents-file`, also into your `AGENTS.md` or `CLAUDE.md`), so any agent knows the workflow.

## Checks (`stet check`)

| Code | Level | Meaning |
|---|---|---|
| NO_CERT | info (error with `--strict`) | nobody has checked this fact |
| BAD_FRONTMATTER / BAD_CERT | error | YAML or certificate does not parse |
| UNREADABLE | error | the file changed twice while Stet opened it: its certificate is unknown |
| EXPIRED / NO_EXPIRY / NO_SOURCE | error | cannot be trusted |
| NEEDS_SIGN | error | high risk, no person signed |
| CONFLICT | error | same `subject`, different `value`, both valid |
| SUPERSEDED_TARGET_MISSING | error | `superseded_by` points nowhere |
| EXPIRING | warn | expires within `expiring_days` (7) |
| UNCONFIRMED | warn | marked unconfirmed |
| CHANGED | error | the text changed after it was checked (`content_sha256`) |
| STALE_MARKER | warn | text says SUPERSEDED/OUTDATED/DEPRECATED but the certificate is valid |
| UNKEYED_SIGN | warn | a high-risk fact signed by a `person:` while the folder has no `.stet/people.yml` (`stet sign --unkeyed`) |
| BAD_NAME | warn | the file name has control or invisible characters, such as a line break |
| UNPINNED | warn | the folder has a `people.yml` or `require_signature: true`, but nobody pinned the policy on this machine |
| NO_FACTS | warn | no Markdown file in the folder |
| NONE_VALID | warn | facts exist, but none has a valid certificate |
