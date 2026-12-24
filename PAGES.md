# Trust pages

A company can show its agents on a page: the certificates, the 16 answers ([ANSWERS.md](ANSWERS.md)), the end dates, and who signed what. Buyers get a link in place of files. This file describes what the company sends to a page server, what the page shows, and what the server may not do. A page server is a separate service. Any server that follows this file works with `stet page`.

A page is not a check. **That a company has a page does not mean that Stet checked it.** Each certificate keeps its own level, and each answer keeps its source.

## Four rules

1. **The company decides.** Stet sends nothing without a command. `stet page publish` first shows what everybody can read and what only the server gets.
2. **The domain decides.** A page belongs to a domain, not to a name. The file on the domain must name the agent and its key.
3. **The levels stay apart.** Self-declared, verified and audited have other words, and self-declared is never green.
4. **A bad state stays.** An expired or revoked certificate stays on the page. A replaced or withdrawn one leaves a line.

## The domain names the key

The file `https://<domain>/.well-known/stet-agent.json` ([AGENT-CERT.md](AGENT-CERT.md#domain-proof)) needs the field `key_sha256` in the entry of the agent. It is the fingerprint of the receipt key in the certificate. `stet page domain` prints the entry.

```json
{ "v": 1, "type": "stet-agent-list", "domain": "acme.example", "agents": [
  { "id": "agent:acme.example/support-bot", "serial": "self_0123456789abcdef", "key_sha256": "<64 hex>" } ] }
```

Only the holder of this key can then change the page of this agent. Without `key_sha256` nobody can. A certificate alone is not enough: it is public, and a stranger could copy it.

## The signed request

There is no account and no password. Each change is one document, signed with the receipt key of the agent (Ed25519 or P-256 over canonical JSON, as in [RECEIPTS.md](RECEIPTS.md)), sent with `POST <site>/api/v1/requests`. Schema: `schema/page-request.v1.schema.json`.

```json
{ "v": 1, "type": "stet-page-request", "site": "https://pages.example", "agent": "agent:acme.example/support-bot",
  "do": "publish", "issued": "2026-12-24T09:00:00.000Z", "key": "<public key, PEM>", "body": { }, "sig": "…" }
```

| `do` | `body` | What it does |
|---|---|---|
| `publish` | `certificate`, `answers`, `show` | Makes the page, or replaces what is on it |
| `withdraw` | empty | Takes the page off and ends its private links. A line stays |
| `search` | `on` | May the public search of the server name this agent? `false` until the company says `true` |
| `share` | `id`, `until`, `sealed` | Stores a sealed text for a private link |
| `unshare` | `id` | Ends a link and deletes the sealed text |
| `links` | empty | Lists the links of this agent |

A server must refuse a request:

- for another `site`, so a request to one server cannot be used at another one
- older than 10 minutes, or more than 5 minutes in the future
- not newer than the last accepted request of this agent. This stops a replay, also of two copies at the same time
- when the domain does not name the agent with this key, and for `publish` with this serial. To end a link, or to say `search` `false`, the key of the last publish is enough, so this works while the website is down
- with a certificate that is expired, revoked, changed or older than one that was there before. A certificate of Stet needs the registry: when it cannot be read, nothing is accepted

A server reads the file of a domain at most once a minute, over https, from public addresses only, without redirects, with a limit for time and size.

## What a page shows

Always: agent, serial, level, state, dates. The state is calculated when somebody reads the page, never when it is stored.

By default also: the company name and who checked it, the purpose, the actions, the contact address, the model and host as the company declares them, the 16 answers with their sources, and who signed what. **A person is shown as a role**, for example "the person who signed the mandate".

The company opens more with `--show`:

| `--show` | Opens |
|---|---|
| `people` | Names and addresses of people |
| `limits` | The amounts of the mandate |
| `notes` | The reasons that a person wrote into signed answers |
| `files` | The signed files themselves, with all of the above |

Fields that are closed in the certificate (`--hide`, see AGENT-CERT.md) stay closed. The command has no way to open them on a public page. The server gets the whole certificate, because it must check it. So it gets names and amounts that the page does not show, and the command lists them under "The server gets this and does not show it".

| State | Meaning |
|---|---|
| Current | The certificate holds now, and the domain names it |
| Expired, revoked | It does not hold any more. It stays on the page |
| Not named by the domain | The file on the domain does not name this agent with this key now. The page shows no details |
| Not known now | The registry, or for more than 7 days the domain, could not be read |

A certificate of the domain that the registry of Stet lists as revoked gets a line on the page also when the company never sent it.

## Private links

A buyer gets more than the public page through a link that the company makes for this buyer:

```bash
stet page share --to https://pages.example --for "Buyer Ltd" --days 30 --reveal all
```

- The command seals the certificate, the chosen closed fields and the answers on this computer (AES-256-GCM, a new random key for each link). The server stores the sealed text and cannot read it. The key stands in the link after the `#`. A browser does not send this part.
- The sealed text is bound to the server, the id, the agent and the end date. The browser checks the opened fields against the signed certificate.
- The name of the receiver is in the sealed text and in `.stet/agent/links.json`. The server does not know it.
- A link ends after 1 to 90 days, or at once with `stet page unshare`. The server then deletes the sealed text. A link that ended, was taken back or never existed gives the same answer.
- `stet page links` shows how often a link was opened, and the last day. The server stores no address, no browser and no time. A mail scanner that runs scripts counts too.
- `stet page open '<link>'` opens a link without the script of the server. Use it when you do not want to trust the server.

**Whoever has the link can read it.** A link cannot be called back from a buyer who saved the text. Do not put into a certificate or an answer what may never leave the company.

The page of a link must have: no public title, `noindex`, `no-store`, `Referrer-Policy: no-referrer`, no script from another place.

There is no form to ask for access. A buyer without a link sees the contact address of the certificate.

## The search

A server can have a public search. It names an agent only after `stet page search on`. The server must say on the page how the results are sorted, and the order may not follow the level or a payment. A server whose search is off gives no list, no number and no sitemap.

## The badge and the frame

`<site>/badge/<domain>.svg` and `<site>/badge/<domain>/<name>.svg` are images that the server makes at each view, so they show the state of now. A copy does not: link to the image, do not save it. It is green only for a current certificate of Stet, and never for a self-declared one. `<site>/embed/<domain>` is a table for a frame, without a script. A link back is never a condition for a page.

## What this does not protect against

- A server that lies. It can show a wrong page. Check the certificate with `stet agent verify`, and a private link with `stet page open`.
- Somebody who controls the website and the folder of the agent. That is the company, for Stet.
- A lookalike domain. The page shows the domain first and large, and letters of another alphabet in their technical form (`xn--`). Read it.
- A wrong statement of the company. The page says that it comes from the company. It cannot say that it is true.
