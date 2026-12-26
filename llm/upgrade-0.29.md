# Stet: upgrade from 0.28 to 0.29

What it is for: update Stet, and give an agent a free certificate that your own domain confirms.

The formats stay as they are: facts, keys, receipts, mandates and certificates of older versions are read as before. You must change nothing.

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

## 2. What is new

| Task | Command |
|---|---|
| Mandate, self-declared certificate and the files for the website, in one step | `stet agent start` |
| Does the website confirm the agent of this folder? | `stet agent check` |
| A new certificate with the same key. The list on the website stays as it is, only a `serial` in it is updated | `stet agent start --renew` |
| The same for many agents of one domain | `stet agent bulk --from agents.json --state <private folder> --out <website folder>` |
| Accept a self-declared certificate while its domain names it | `--accept domain-confirmed` on `stet agent verify`, `act check`, `gateway` and `deal` |

`certificate.md`, section 4, has the steps. `verify.md`, section 1, says what the answer means.

## 3. What is different

- **`stet agent verify agent:<domain>/<name>`** for an agent that the registry does not have: until 0.28 it ended with exit 2 at once. Now it asks the domain. When the domain names the agent: exit 1, with `domain_confirmed`. When not: exit 2, as before. It is never exit 0 without `--accept`.
- **`stet agent self-declare --days`** takes a whole number, at least 1. Until 0.28 it also made a certificate that had ended already.
- **The Python hooks** never raise a warning as an error (`python -W error`). Until 0.28, a missing receipt could then make a tool that ran look like one that failed (OpenAI Agents SDK, PraisonAI). Copy the new file of your hook from `examples/`.
- **`stet page domain`** prints no `serial` for a self-declared certificate. An entry that has one still works, and must then fit the certificate.
- **An older version of Stet** that checks such an agent says "is not in the registry", exit 2. It accepts nothing by mistake.
