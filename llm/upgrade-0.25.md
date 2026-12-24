# Stet: upgrade from 0.24 to 0.25

What it is for: update Stet, give the keys of your people a password, and change people without a new signature on every fact.

Your facts, keys, receipts, mandates and certificates stay as they are. For an upgrade from 0.23, read `upgrade-0.24.md` first.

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
```

Run the last one in your own fact folder.

## 2. What a person should do once

1. Give each key file a password: `stet person lock --key <old person.pem> --out <new folder>`. Try the new file once, then delete the old one. An agent that runs as the same user can read a file without a password, and then it can sign as that person.
2. Run `stet person list`. When it warns that only one person can sign, list a second one.
3. Copy the hook files again (`stet_hooks.py`, `stet_guardrails.py`): the ones of 0.24 cannot make an approval when `STET_AGENT` is set.

## 3. What is new

| Task | Command |
|---|---|
| A new key for the same person. The facts that they signed stay valid | `stet person replace` |
| A person leaves. The facts that they signed stay valid until they expire | `stet person leave` |
| A key was stolen. It stops at once, also for what it signed | `stet person revoke` |
| A password for a key | `stet person lock`, and `stet person keygen` asks for one on a terminal |
| Sign with a YubiKey, an HSM or a cloud KMS | `--sign-cmd` on `stet sign`, `stet mandate sign`, `stet act approve`, `stet attest` |
| Rules for Claude Code on the computers of a company | `examples/claude-code/` in the repository |

`keys.md` has the details and the emergencies.

## 4. What you may see, and what to do

| What you see | Why | What to do |
|---|---|---|
| `stet person add` refuses: `is listed with another key` | Before, the new key took the place of the old one, and all facts of the person failed | `stet person replace`. Stolen: `stet person revoke` first |
| `this is a private key` for `--pub` | 0.24 wrote it into `.stet/people.yml` | Give `person.pub.pem` |
| `has the private key of … in it`, and nothing is served | Such an entry is in `.stet/people.yml`. Whoever read the file can sign as that person | A person takes the entry out, runs `stet pin`, and lists a new key |
| `this is the key of person:…` | One key stands for one person | Each person makes a key of their own |
| `this is the key of person:…` for the same person with a new address | The key stays with the old name, also after `stet person leave` | The person makes a new key for the new address |
| `stet act approve`, or `stet attest` with `--key`, is `PERSON_ONLY` | `STET_AGENT` is set in this shell, so an agent runs it | The person runs it in a shell without `STET_AGENT`. An agent attests without `--key` |
| More text before a signature | Stet shows all that the signature covers, on the terminal | Read it. That is what the person signs |
| The whole text, also the arguments of a call, in the log of a CI job | `stet sign`, `stet mandate sign` and `stet act approve` write it to stderr when there is no terminal | Keep these logs private, or send stderr to a file that you delete |
| A running gateway refuses each approval with `policy_changed` | `.stet/people.yml` or `.stet/config.yml` changed since the last pin, or was deleted. 0.24 still accepted the approvals of a mandate | A person looks at the change and runs `stet pin` |
| `Stet cannot write in the state folder` | The commands that change people keep their pin there | Run them as the user who owns that folder |
| `there is no terminal to ask on` | The key has a password, and a script runs the command | A person runs it in a terminal, or the script uses `--sign-cmd` |
| Another machine with 0.24 shows `bad_signer` for a fact of a person who left | 0.24 does not know the list of former keys. It refuses more, never less | Update that machine |

## Usual mistakes

- **Changing people with 0.24 after a change with 0.25.** 0.24 drops the lists `former` and `revoked` when it writes the file. Update all machines first.
- **A mandate is forgotten.** The commands above change who may sign facts. A mandate names people itself. Give `--mandate <file>`, and Stet says what must be signed again.
