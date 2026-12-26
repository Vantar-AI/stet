# Trust pages

A company can show its agents on a page: the certificates, the 16 answers ([ANSWERS.md](ANSWERS.md)), the end dates, and who signed what. Buyers get a link in place of files. This file describes what the company sends to a page server, what the page shows, and what the server may not do. A page server is a separate service. Any server that follows this file works with `stet page`: `--to` or `STET_PAGE_SITE` names it. Without them the command asks `https://trust.vantar.xyz`.

A page is not a check. **That a company has a page does not mean that Stet checked it.** Each certificate keeps its own level, and each answer keeps its source.

## Four rules

1. **The company decides.** Stet sends nothing without a command. `stet page publish` first shows what everybody can read, what only the server gets, and the address of the terms (`<site>/terms`).
2. **The domain decides.** A page belongs to a domain, not to a name. The file on the domain must name the agent and its key.
3. **The levels stay apart.** Self-declared, verified and audited have other words, and self-declared is never green.
4. **A bad state stays.** An expired or revoked certificate stays on the page. A replaced or withdrawn one leaves a line, until one year after its last day.

## The domain names the key

The file `https://<domain>/.well-known/stet-agent.json` ([AGENT-CERT.md](AGENT-CERT.md#domain-proof)) needs the field `key_sha256` in the entry of the agent. It is the fingerprint of the receipt key in the certificate. `stet page domain` prints the entry.

```json
{ "v": 1, "type": "stet-agent-list", "domain": "acme.example", "agents": [
  { "id": "agent:acme.example/support-bot", "key_sha256": "<64 hex>" } ] }
```

A certificate of Stet also needs its `serial` in the entry. A self-declared one does not (since 0.29): the key signed it, so a renewal changes nothing in the file. An entry that has a `serial` still speaks only for that certificate. A server older than 0.29 needs it in each entry.

Only the holder of this key can then change the page of this agent. Without `key_sha256` nobody can. A certificate alone is not enough: it is public, and a stranger could copy it.

## The signed request

There is no account and no password. Each change is one document, signed with the receipt key of the agent (Ed25519 or P-256 over canonical JSON, as in [RECEIPTS.md](RECEIPTS.md)), sent with `POST <site>/api/v1/requests`. Schema: `schema/page-request.v1.schema.json`.

```json
{ "v": 1, "type": "stet-page-request", "site": "https://pages.example", "agent": "agent:acme.example/support-bot",
  "do": "publish", "issued": "2026-12-24T09:00:00.000Z", "key": "<public key, PEM>", "body": { }, "sig": "…" }
```

| `do` | `body` | What it does |
|---|---|---|
| `publish` | `certificate`, `answers`, `show`, and `hide` when the contact address stays off the page | Makes the page, or replaces what is on it |
| `withdraw` | empty | Takes the page off and deletes its private links. A line stays until one year after the last day of the certificate |
| `search` | `on` | May the public search of the server name this agent? `false` until the company says `true` |
| `share` | `id`, `until`, `sealed`, `proof_sha256` | Stores a sealed text for a private link |
| `unshare` | `id` | Ends a link and deletes the sealed text |
| `links` | empty | Lists the links of this agent |

A server must refuse a request:

- for another `site`, so a request to one server cannot be used at another one
- older than 10 minutes, or more than 5 minutes in the future
- with a time in the certificate that is not an ISO time in UTC (`2026-12-25T09:00:00Z`). Only pages ask for this: `stet agent verify` reads such a certificate as before
- not newer than the last accepted request of this agent, or the same as an accepted one. This stops a replay, also of two copies at the same time
- when the domain does not name the agent with this key, and for `publish` with this serial. To end a link, or to say `search` `false`, the key of the last publish is enough, so this works while the website is down. Such a request does not count as the last one, so it cannot make a newer request of the company too old. When the domain names only another key for the agent, the old key can send nothing
- when a text of the company is too long, has a line break, or looks like a word of Stet: `agent.name` up to 80 characters and without the words Stet, Vantar, Verified, Audited and Certified, the legal name up to 200, the purpose up to 500. In a self-declared certificate no text may name Stet or Vantar, except the legal name when it has the word itself and no word such as "by" or "checked" ("Stet Oy"): then a warning stands next to it. The Swedish word "väntar" is fine. Letters of other alphabets that look the same count as the same (`src/lookalike.ts`). A company name with Verified, Audited or Certified in it is accepted, because honest companies have such names, and the page then says that the word means no check
- when a list of the mandate has more than 200 entries (`actions`, `limits`, `amount_actions`, `approvers`, `arg_rules`)
- with a certificate that is expired, revoked, changed, or dated more than 5 minutes in the future. The same for signed answers
- with a certificate that is older than one that was there before. This compares only with certificates of keys that the domain names now: somebody who stole an old key cannot stop the new one
- with a certificate of Stet while the registry cannot be read
- for a domain that it does not serve, for example because it works by invitation. It says so before it reads anything from the web

A server reads the file of a domain over https, from public addresses only, without redirects, with a limit for time and size. For `publish` it always reads the file again, so a key that the company took out of the file is out at once. For the other requests a reading of the last minute is enough. Requests with a key that the last reading does not name can make a server read a domain once a minute, and it counts per hour how often one sender makes it read something, and how often one website is read. These limits are for strangers: they never stop a view, and they never stop a key that the domain names. For a self-declared certificate it reads nothing but this file: anybody can make such a certificate and name any address in it. It keeps what it read only when that is a valid file.

Two requests of one agent at the same time: one is first, and the other one then counts for what the first one left. No line gets lost, and a link is stored only when the page is there. When another key publishes than before, the search is off again: another owner decides again.

## What a page shows

Always: agent, serial, level, state, dates. The state is calculated when somebody reads the page, never when it is stored.

The headline is the agent id. A name of the agent is a text of the company, and stands below as "name given by the company".

By default also: the company name and who checked it, the purpose, the actions, the contact address of the certificate (a buyer without a link needs it, so give an address that may be public, or turn it off with `--no-contact`), the model and host as the company declares them, the 16 answers with their sources, and who signed what. **A person is shown as a role**, for example "the person who signed the mandate".

The company opens more with `--show`:

| `--show` | Opens |
|---|---|
| `people` | Names and addresses of people |
| `limits` | The amounts of the mandate |
| `notes` | The reasons that a person wrote into signed answers |
| `files` | The signed files themselves, with all of the above |

Fields that are closed in the certificate (`--hide`, see AGENT-CERT.md) stay closed. The command has no way to open them on a public page. The server gets the whole certificate, because it must check it. So it gets names and amounts that the page does not show, and the command lists them under "The server gets this and does not show it".

**The state is never better than the answer of `stet agent verify --strict`** with the same files. Where a part of the check could not run, the state is "cannot be checked", never "Current". Then the page says no name as checked, and the 16 questions have no answer.

| State | Meaning |
|---|---|
| Current | The certificate holds now, and the domain named it in the last hour (up to 3 hours when the website cannot be read) |
| Expired, revoked | It does not hold any more. It stays on the page |
| Not named by the domain | The file on the domain does not name this agent with this key now. The page shows no details |
| Cannot be checked | The registry could not be read for more than 3 hours, or its revocation list is late. The domain could not be read for more than 3 hours. The statement or the keys of the tester could not be read (audited). The directory of the web request keys could not be read (certificates with `web_bot_auth`) |
| Not valid | A signature or a file does not fit, a tester does not list the key any more, or the directory of the company does not list the web request key |

A server reads the domain again before it answers when its last reading is older than one hour. A file that is gone (404) or that does not name the agent counts at once. Only when the website cannot be reached, the last reading counts for 3 hours. After that the names and texts stay for 7 days without "Current", and then the page shows only the certificate line. The files of testers and of the registry follow the same 3 hours. The time counts from the reading: the list of the registry itself is signed again every 12 hours, and it says until when it holds. A server may keep a finished page or badge for one minute, but not one that says "Cannot be checked".

On the page of a company with many agents, an agent can have a short form (`"short": true` in the data): the same state and names, without the 16 answers and the signatures. They are on the page of the agent.

The person who runs a server can hide one agent or one domain, for example after a report. The page and the badge then say that they are hidden, and show no state.

A server never leaves out something in silence: when a page does not list all lines, it says how many are missing. Lines of revoked certificates come first.

A certificate of the domain that the registry of Stet lists as revoked gets a line on the page also when the company never sent it, until one year after its last day. The server stores only this line, not the certificate.

## Private links

A buyer gets more than the public page through a link that the company makes for this buyer:

```bash
stet page share --for "Buyer Ltd" --days 30 --reveal all
```

- The command seals the certificate, the chosen closed fields and the answers on this computer (AES-256-GCM, a new random key for each link). The server stores the sealed text and cannot read it. The key stands in the link after the `#`. A browser does not send this part.
- The sealed text is bound to the server, the id, the agent and the end date. The browser checks the opened fields against the signed certificate.
- The name of the receiver is in the sealed text and in `.stet/agent/links.json`. The server does not know it.
- A link ends after 1 to 90 days, or at once with `stet page unshare`. The server then deletes the sealed text. A link that ended, was taken back or never existed gives the same answer.
- To get the sealed text, the browser shows that it has the key: it sends a value that is made from the key, and nobody can calculate the key from it. The id alone gives nothing, and does not count as opened.
- `stet page links` shows how often a link was opened, and the last day. The server stores no address, no browser and no time. A mail scanner that runs scripts counts too.
- `stet page open '<link>'` opens a link without the script of the server. Use it when you do not want to trust the server.

**Whoever has the link can read it.** A link cannot be called back from a buyer who saved the text. Do not put into a certificate or an answer what may never leave the company.

The page takes the key out of the address bar after it opened the text, so a screenshot or a shared screen does not show it. To open it again, use the link from the message.

The page of a link must have: no public title, `noindex`, `no-store`, `Referrer-Policy: no-referrer`, no script from another place.

There is no form to ask for access. A buyer without a link sees the contact address of the certificate, or the domain when the company turned the address off.

## The search

A server can have a public search. It names an agent only after `stet page search on`. Search engines may list the page of a company only when every agent on it has the search on, and only while the domain names one of them. The server must say on the page how the results are sorted, and the order may not follow the level or a payment. A server whose search is off gives no list, no number and no sitemap.

## The badge and the frame

`<site>/badge/<domain>.svg` and `<site>/badge/<domain>/<name>.svg` are images that the server makes at each view, so they show the state of now. A copy does not: link to the image, do not save it. It is green only for a current certificate of Stet, and never for a self-declared one. `<site>/embed/<domain>` is a table for a frame, without a script. A link back is never a condition for a page.

## What this does not protect against

- A closed field whose value is easy to guess, when a hash in the certificate covers it too ([AGENT-CERT.md](AGENT-CERT.md#hidden-fields-since-011)).
- A server that lies. It can show a wrong page. Check the certificate with `stet agent verify`, and a private link with `stet page open`.
- Somebody who controls the website and the folder of the agent. That is the company, for Stet.
- A lookalike domain. The page shows the domain first and large, and letters of another alphabet in their technical form (`xn--`). Read it.
- A wrong statement of the company. The page says that it comes from the company. It cannot say that it is true.
