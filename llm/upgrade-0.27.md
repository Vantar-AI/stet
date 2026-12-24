# Stet: upgrade from 0.26 to 0.27

What it is for: update Stet, check one thing about hidden fields, and show your agent on a public page.

The formats stay as they are: facts, keys, receipts, mandates and certificates of older versions are read as before.

## 1. Update and look

```sh
# NOT RUN IN THE TEST: it installs from npm
npm i -g @stetdev/stet@latest
```

```sh
stet --version
# exit 0
stet init
# exit 0
```

## 2. Did you hide a field in a self-declared certificate?

Only then you must do something. Before 0.27 the serial of a self-declared certificate was made from the request, with its hidden fields. Somebody who has the certificate could guess a hidden value and check the guess. A certificate that Stet issued (`sac_…`) is not affected by this.

1. Make a new certificate with `stet agent self-declare` and the same `--hide`. Its serial is random.
2. Change what names the old serial, for example `/.well-known/stet-agent.json` on your domain.
3. A copy that somebody already has does not change. If the hidden value matters, change the value too.

Stet now also warns about hidden fields that a hash without salt covers, for example the whole mandate. AGENT-CERT.md, "Hidden fields", has the remedy.

## 3. What is new

| Task | Command |
|---|---|
| Print the entry for the file on your domain, with the key of the agent | `stet page domain` |
| Show an agent on a public page. You see first what everybody can read | `stet page publish` |
| Open closed fields for one receiver, for some days | `stet page share --for "<receiver>" --days 30` |
| End a private link, or take the page off | `stet page unshare <id>`, `stet page withdraw` |

`page.md` has the steps. The server of Stet is `https://trust.vantar.xyz`. It takes companies by invitation now: write to hello@vantar.xyz.

## 4. What can look different

- The check in the browser accepts certificates with a `url_host` or `email_domain` rule. The build of 0.26 called them not valid, and the command line was right.
- A broken host name such as `xn--zz.example` in a `url_host` or `email_domain` rule is refused on each version of Node. Before, Node 24 took it.
- `stet agent verify --questions` needs less time for a mandate with a very long list of limits.
