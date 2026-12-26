# Stet: a page for buyers, and private links

What it is for: show the certificates and the 16 answers of your agents on a page, and open more of them for one buyer.

A page server is a separate service. The one of Stet is `https://trust.vantar.xyz`. `--to` or `STET_PAGE_SITE` names another one. Stet sends nothing without a command. Who sends a page accepts the terms of the server: `<server>/terms`. Show the person this address.

You can prepare a page. A person publishes it. A page does not say that Stet checked the company: each certificate keeps its level, and each answer keeps its source.

## 1. A certificate

The page needs a certificate in this folder. A self-declared one is enough. See `certificate.md`.

```sh
mkdir bot && cd bot
stet init
# exit 0
stet mandate new mandate.json --agent agent:example.com/bot --by person:jane@example.com --action answer_questions
# exit 0
stet agent init --id agent:example.com/bot --operator "Example Inc" --domain example.com --mandate mandate.json --responsible person:jane@example.com --contact security@example.com
# exit 0
stet agent self-declare --mandate mandate.json
# exit 0
```

## 2. The file on the domain

A page belongs to a domain. The website must name the agent and its key. This prints the file and the address for it.

```sh
stet page domain
# exit 0
# shows "key_sha256"
# shows "https://example.com/.well-known/stet-agent.json"
```

The person puts the file on the website. When there is one already, add only the new entry. For a self-declared certificate the entry has no `serial`: a renewal changes nothing in this file. A certificate of Stet needs the new `serial` after each renewal.

The page is "Current" only while the website serves this file: a page server reads it each hour. When the file is gone, or does not name the agent, the page says so at once.

## 3. Look at the list, then a person publishes

Without `--yes` and without a terminal, nothing is sent. The answer lists what everybody can read (`everybody`) and what the server gets and does not show (`server_only`). It ends with exit 1, because nothing was published. Show both lists to the person.

```sh
# PERSON ONLY: this puts the certificate on a public page. Without --yes it only prints the list
stet page publish --to https://pages.example
# exit 1
# shows "sent": false
# shows "server_only"
```

By default the page shows no name of a person, no amount and no reason from a signed answer. `--show people,limits,notes` opens them. The contact address of the certificate is public, and `--no-contact` turns it off. `--answers signed.json` adds signed answers, see `ready.md`. For a job that renews a certificate, the person can write the command with `--yes` into the job.

## 4. Later

| Command | What it does |
|---|---|
| `stet page publish` | The same again after a renewal. The old certificate keeps a line on the page |
| `stet page share --for "<receiver>" --days 30 --reveal all` | A private link. It opens closed fields for one receiver. The link is shown once |
| `stet page links` | Each link, how often it was opened, and the last day |
| `stet page unshare <id>` | Ends a link at once |
| `stet page search on` | The public search of the server may name the agent. Off by default, and off again when another key publishes |
| `stet page withdraw` | Takes the page off. A line with the serial, the level, the dates and the state stays until one year after the last day of the certificate |

## You got a private link

Put the link in quotes: a shell cuts it at the `#`. The command opens it on this computer and checks the text against the signed certificate. Exit 0: the certificate holds now. Exit 1: it does not, and `page.state` says why.

```sh
# NOT RUN IN THE TEST: needs a link
stet page open 'https://pages.example/s/<id>#<key>'
```

In a browser the key goes out of the address bar after the text is open. To open it again, use the link from the message.

Do not send the link to another tool or a web service: whoever has it can read it.
