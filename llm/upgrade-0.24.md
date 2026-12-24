# Stet: upgrade from 0.23 to 0.24

What it is for: update Stet and correct your own setup where 0.24 answers in another way.

0.24 is stricter: it refuses more, and it says more often that it could not check something. Your facts, keys, receipts and certificates stay as they are. Update all machines that work together, and both sides of a deal.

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
stet check --strict
# exit 0
stet receipts verify
# exit 0
```

Run the last two in your own fact folder. Then make one call that must be allowed and one that must be denied, through your real hook or gateway. Update your copy of the hook files (`stet_hooks.py` and the others): they are not part of the npm command.

## 2. What you may see, and what to do

### Calls of an agent (hooks, `stet act`, `stet gateway`)

| What you see | Why | What to do |
|---|---|---|
| The Claude hook asks a person for tools that ran before | The hook no longer answers "allow". It only stops or stays silent | Put the tools into `allowed_tools`, or pass `answer_allow=True` |
| The Claude hook does not check the tools of your MCP server | The hook needs the names of the servers | Name them in `matcher` or `servers=` |
| The tool in a receipt is `mcp__shop__issue_refund` | It is the full name now. `action` is as before | Correct your own reports |
| The daily limit is reached earlier | A tool that failed or timed out has the outcome `unknown` and counts until midnight UTC | Normal. `failed_outcome="error"` only for tools that never do half of a job |
| `self_declared` denies | A certificate that the agent signed itself needs a clear yes | `--allow-self-declared`, or `STET_ALLOW_SELF_DECLARED=1` |
| A denial: `--mandate is not the certificate's mandate` | With `--cert`, the mandate file must be the one that the certificate names | `stet agent init`, then `stet agent self-declare` or an order for a new certificate |
| A denial: `the mandate is for agent:…, the call is by agent:…` | The mandate must name the agent of the call | Give the right `--mandate`, or the right `--agent` |
| Exit 2 for a mandate file that worked before: `unknown field`, `a second limit`, `sets neither max_per_action nor max_per_day`, `is not in actions` | The mandate is read strictly. A typing mistake or a field of your own is an error | Correct the file. A comment goes into the top-level field `description` or `comment`. The file is then another one: the person signs it again, then `stet agent init` and a new certificate |
| Exit 2 for a bad `human_approval_over`, before exit 3 | The same strict reading. The form is `"250.00 USD"` | Correct the file |
| Exit 2 for an empty value of a flag | An empty value is an error now | Correct the command. The message names the flag |
| Exit 2 for `stet check --help`, `stet act check --help`, `stet agent verify --version` and other commands whose exit code is a decision | Help is not a yes. The text is still printed | `stet help`, or `stet --version` |
| `stet act record` with a wrong or empty flag: exit 1 and `"written": true` | The call ran, so its receipt is written, with what is known. Before: exit 2 and no receipt | Read `ignored` and correct the command for the next call. Do not record the call a second time |
| A denial after a receipt without an amount | Then the sum of the day is not known | `errors.md`, section 3 |
| `.stet is a symbolic link`: exit 2, and `stet act check` denies with `stop_unreadable` | Stet does not use a link for `.stet`, `.stet/agent`, the receipts or the facts. A key file may be a link only inside `.stet/keys` | Put the real folder there. To share it, give `--root <the real folder>` |
| No call runs through the gateway while a receipt cannot be written | Each call needs its receipt | Look at the rights and the space of the gateway folder |
| An answer with `upstream_closed` | The server ended during the call, and the client gets an answer for each open call | `errors.md`, section 3 |
| A denial after a deleted or cut log (`truncated`) | The daily sum needs the whole log | A person: `stet receipts accept-head --reason "…"` |
| A denial names a file in `.stet/spend/` | A reserved call was never recorded | Record it: `stet act record … --reservation <id>` |
| `stet act approve` refuses | `--args-file` and `--args-sha256` do not fit together | Give one of them |
| Lines with `upstream\|` in the log of the gateway | They are the words of the real server | Nothing |

### Facts

| What you see | Why | What to do |
|---|---|---|
| `UNPINNED` | Nobody confirmed the list of signers on this machine | A person looks at `.stet/people.yml` and runs `stet pin` |
| `policy_changed`, and no fact is served | The list of signers or the risk rules changed after `stet pin` | A person looks at the change, then `stet pin` |
| `PERSON_ONLY`, exit 2 | `STET_AGENT` names an agent, and the command is a decision of a person: `pin`, `person add`, `sign`, `mandate sign`, `act approve`, `act resume`, `evidence sign`, `receipts accept-head`, `agent forget-registry` | A person runs it in a shell without `STET_AGENT` |
| `NEEDS_PEOPLE` for `stet attest … --risk low` | Only a listed person with a key lowers a risk | A person: `stet person add`, then again with `--key` |
| `stet fetch` with another address than `/.well-known/stet.json`: exit 2 | Only that path speaks for a domain | `stet fetch <domain>`, or `--key <public.pem>` with the key from the company |
| `not_read` in `stet sources` | A source outside the folder or on an address inside your network is not read | `--local-sources`, when you trust all who write the facts |
| `"source": "internal"` in a published fact | Only https pages of your own domain are shown | List other domains in `publish.sources` in `.stet/config.yml` |
| `UNREADABLE` for a large file | A fact has at most 2 MB | Make it smaller |
| A public fact goes out without `title` and `jsonld` | They were changed after the check | Attest or sign again. The answer has the command |
| `BAD_NAME` | A file name has invisible characters | Rename the file |
| `stet brief` gives a number in place of a name | It names only files with a plain name | Nothing |
| The renew workflow leaves out facts | It takes only facts with an https source and a plain file name | See "Not renewed" in the pull request. Check these by hand |
| The renew workflow fails with a wrong `FACTS_ROOT` | Before, it was green and did nothing | Correct the path |
| The address in a `stet fetch` receipt is shorter | Without user name, query and fragment | Nothing. `stet receipts query <full address>` still finds it |

### Certificates, receipts and reports

| What you see | Why | What to do |
|---|---|---|
| `status_stale`, exit 1 from `stet agent verify` | The list of revoked certificates is more than 24 hours past its `next_update`, the time when a newer list was due (`--strict`: more than 5 minutes past it) | Try again later. When it is your own registry: `stet issuer refresh-status` on a schedule. A list that you give as a file still gives only a warning |
| `plain http … is read only on this machine` | A registry and a certificate address need https | Use the https address |
| `not in the registry`, or a warning that names `--registry`, for a certificate of a private registry | Only the registry that you choose counts, not an address inside the certificate | `--registry <url>` or `STET_REGISTRY` |
| `status_rollback` after you built your own registry again | This machine remembers what it saw | A person: `stet agent forget-registry` |
| A file with the name of a serial or an agent id is not read | Such a name is always looked up in the registry | `./<name>` |
| `stet agent init` refuses the mandate | It is over, or it has a mistake | Correct it, see above |
| `stet receipts checkpoint`, `prove` or `anchor` refuses | They sign only a log that is complete | `stet receipts verify`, then see `errors.md`, section 6 |
| The issuer asks for a second file | The issuer checks the mandate itself | Send `.stet/agent/request.json` **and** `.stet/agent/mandate.json`. Both have mode 0600 |
| `head_missing` | The log was deleted, cut or started again after the certificate was made | Keep the log. When it is lost: a new request, and renew the certificate |
| `head_not_checked` | Nobody can see the end of the log, for example when only the gateway writes it | A warning. With `--strict` it fails |
| `not_checked` from `stet behave verify` or `stet behave card` | The key of the agent is not in this folder | `--key <the agent's public.pem>` |
| `not_checked` from `stet evidence verify --cert … --offline` | Nobody could check the certificate | `--issuer <issuer.json>`, and `--log` and `--revoked` |
| `witness_unpinned` with `--strict` | A file of a witness can lose its end | `--witness-head` or `--witness-min-entries` |
| `stet report --audit --key …` asks for a second key | The log has receipts of a gateway | `--gateway-key <gateway public key>` |
| `stet issuer issue` or `renew` asks for `--mandate` | The issuer compares the mandate with the request | `--mandate <file>`. For another format: `--mandate-not-checked` |
| No new certificate for a key: `which was revoked for key_compromise` | The key is in a certificate that was revoked because the key was stolen | A new key: a new folder (`stet init`), or `stet keys new --replace` when the folder has no receipts. For a gateway key: `stet gateway keygen --out <dir>`. Then `stet agent init` and a new order |
| `stet issuer issue` or `renew` stops and names a field | A new certificate would show what the old one hides | `--hide <field>` or `--reveal <field>`: a person decides |

### Deals

| What you see | Why | What to do |
|---|---|---|
| `bad_format` on the other side | A deal with `--to` has a new format. 0.23 refuses it | The other side updates too |
| Exit 3 or 4 from `stet deal offer` or `accept` | Stet signs only what `stet act check` allows | Exit 3: tell the user. Exit 4: show the person the draft and the command |
| `stet deal accept` or `offer` refuses: `hides fields` | Your own certificate hides a part of the mandate, and Stet has to compare the deal with it | `--mandate <the mandate file>` |
| `stet deal accept` refuses an offer that is older than your certificate, and `offer --to` a certificate that is not good today | Both certificates must be good on the day of the offer and on the day when the deal is complete | A new offer, with certificates that are good today |
| The daily limit is used up by offers | A signed offer counts, also when nobody accepts it | Offer only what you want |
| `issuer_not_given` | Nobody checked who signed the certificate | `--online`, or `--issuer <stet-issuer.json>` |
| `not_checked` in the answer of `stet deal verify` | Points that the files do not show | Read them. `--strict` fails for each |

### Programs that read the output of Stet

- Text for people changed in many places. Read the JSON (`--json`, or a pipe), not the text.
- The JSON has the same values. Invisible characters are written as `\uXXXX`. A parser sees no difference. A comparison of bytes does.
- `stet value` in a pipe gives the exact value, as before.
- An error of an MCP tool is one line.
- The edge example (`examples/`): `authority` is required, and the `Stet-Mandate` header has more parts.

## Usual mistakes

- **Only the npm package is new.** The hook files and the workflow files in your own repository are copies. Update them too.
- **`--allow-self-declared` everywhere.** Never set it for an agent that has a certificate from Stet.
- **A denial read as a bug of the update.** Read `why` first. `errors.md` has each code.
