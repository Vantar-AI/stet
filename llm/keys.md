# Stet: keys of people

What it is for: help a person keep the key that signs for them, so that an agent cannot sign in their place.

A person signs with their own key: `stet sign`, `stet mandate sign`, `stet act approve`. Stet needs that key once per signature, from a file (`--key <file>`) or from another program (`--key -`).

## The one rule

**An agent must not be able to get the key.** Whoever can read the key file is that person for Stet. An agent that runs as the same user of the computer can read each file of that user. It can then approve its own calls. `PERSON_ONLY` stops an honest agent, not one that wants to cheat.

- Best: the person signs on another computer, or as another user, and gives you the signed file. `stet act approve` needs only the values of the call, not the folder of the agent.
- Good: the key is in a password manager that asks for a fingerprint or a password each time. The person signs in a terminal in which no agent runs. Many managers remember a yes for some time, for the whole terminal program: turn that off for this key.
- Weak: a key file on the computer where the agent runs. Say so to the person.

If you are an agent: never read, move, print or search for the key of a person. Say which command is needed and wait.

## Make a key and use it

```sh
# PERSON ONLY: the person makes the key and gives you only person.pub.pem
stet person keygen --out ~/.stet-person
# exit 0
# shows no password
cat ~/.stet-person/person.pem | stet act approve --agent agent:example.com/support-bot --action refund --amount 40.00 --currency USD --by person:owner@example.com --key - --out approval.json
# exit 0
# shows expires_at
```

Then move the private key into the password manager and delete `person.pem`. Keep a copy that the person can still open when the computer is gone.

## A key from another program

Any program that prints the key works: `<program> | stet … --key -`. Stet waits until the program is ready.

| Where the key is | Program before the pipe | Tested by us |
|---|---|---|
| 1Password | `op read "op://<vault>/<item>/<field>"` | yes |
| HashiCorp Vault | `vault kv get -field=pem secret/<name>` | yes |
| macOS Keychain, stored as base64 | `security find-generic-password -s <name> -w \| base64 -d` | yes |
| Bitwarden | `bw get notes <name>` | no |
| AWS Secrets Manager | `aws secretsmanager get-secret-value --secret-id <name> --query SecretString --output text` | no |
| Google Secret Manager | `gcloud secrets versions access latest --secret=<name>` | no |
| Azure Key Vault, as a secret | `az keyvault secret show --vault-name <vault> --name <name> --query value -o tsv` | no |
| A key file with a password | `openssl pkey -in <file>` | yes, OpenSSL 3 or newer |

- macOS Keychain gives the key to `security` without a question, unless the person stored it with `-T ""`. Without that it is no better than a file.
- A cloud store protects the key only if the account of the agent cannot read it.
- Never put a key into an argument, an environment variable or a chat. Never add `2>&1` before the pipe.

## Keys that do not work

| Message | Why | Do this |
|---|---|---|
| `this is an SSH key` | Stet does not read SSH keys and does not use the SSH agent | `stet person keygen` |
| `this key has a password` | Stet does not ask for passwords | `openssl pkey -in <file> \| stet … --key -` |
| `this is a public key` | `--key` needs the private key | the other file |
| `no key arrived` | The program before the pipe printed nothing | run it alone first, in a terminal where no one else looks |
| `private key must be Ed25519` | A key of another kind | `stet person keygen` |

## When something happens

| What happened | What the person does |
|---|---|
| New computer | Take the same key along. A new key for the same person makes each fact that they signed invalid at once (`BAD_SIGNER`): then they sign each one again |
| Key lost, not stolen | Another person of the list signs. So list two people from the start, also in `approvers` |
| Key stolen | `stet act stop` first. Then a new key: `stet person add` for the same name, and a new mandate and certificate when the person is in `approvers`. Approvals that were given live 24 hours at most |
| A person leaves | Take the person out of `.stet/people.yml`, then `stet pin`. Another person signs their facts again. When they are in `approvers`: a new mandate and a new certificate |
| No internet | Checks go on until the revocation list is due (`next_update`). Then each check with `--cert` denies, on purpose |

## A company that manages the computers

With Claude Code, a company can install the check so that a user or a project cannot turn it off: `examples/claude-code/` in the repository has the settings, the hook and the list of what we tried against it. Other tools: put `stet gateway` on a server, outside of the agent's computer (`gateway.md`).
