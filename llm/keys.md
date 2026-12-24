# Stet: keys of people

What it is for: help a person keep the key that signs for them, so that an agent cannot sign in their place.

A person signs with their own key: `stet sign`, `stet mandate sign`, `stet act approve`. There are three ways: a key file with a password (`--key <file>`), a key from another program (`--key -`), or a device that signs (`--sign-cmd <command>`).

## The one rule

**An agent must not be able to get the key.** Whoever can read the key file is that person for Stet. An agent that runs as the same user of the computer can read each file of that user. It can then approve its own calls. `PERSON_ONLY` stops an honest agent, not one that wants to cheat.

| Where the key is | Can an agent of the same user sign? |
|---|---|
| Another computer, or another user. The person gives you only the signed file | No |
| A device that wants a touch for each signature (`--sign-cmd`) | No |
| A file with a password (`stet person keygen` on a terminal) | No, as long as it does not know the password |
| A password manager | Only if it asks each time. Many remember a yes for some time, for the whole terminal program: turn that off for this key |
| A file without a password | **Yes.** Say so to the person |

A program with all rights of the person can still watch the keyboard or show a false text. Only another device protects from that.

If you are an agent: never read, move, print or search for the key of a person. Say which command is needed and wait.

## Make a key and use it

On a terminal `stet person keygen` asks for a password of 12 characters or more. From a script it cannot ask: then the key is open, and the answer has a warning.

```sh
# PERSON ONLY: the person makes the key and gives you only person.pub.pem
stet person keygen --out ~/.stet-person
# exit 0
# shows person.pub.pem
stet act approve --agent agent:example.com/support-bot --action refund --amount 40.00 --currency USD --by person:owner@example.com --key ~/.stet-person/person.pem --out approval.json
# exit 0
# shows expires_at
```

- A password for a key that the person has already: `stet person lock --key <old file> --out <new folder>`. It stays the same key. The person tries the new file, then deletes the old one.
- Before the question Stet shows the whole text and each point that is signed, on the terminal itself. `NOT SHOWN` means: Stet has only the hash of the arguments. Then open the file and compare. When the file changes while the person types, nothing is signed.
- Nobody can open the key without the password. So list a second person who can sign.
- The password is typed on a terminal of macOS or Linux. There is no flag, no variable and no file for it.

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

- macOS Keychain gives the key to `security` without a question, unless the person stored it with `-T ""`. Without that it is no better than a file.
- A cloud store protects the key only if the account of the agent cannot read it.
- Never put a key into an argument, an environment variable or a chat. Never add `2>&1` before the pipe.

## A device that signs

`--sign-cmd "<absolute path> <words>"` in place of `--key`. The key never leaves the device or the service. Stet gives the program the exact text on stdin and wants one base64 Ed25519 signature (64 bytes) on stdout, within 60 seconds. Stet checks the signature with the key that is listed for the person. When no list is at hand (`stet act approve` without `--mandate`), add `--pub <public.pem>`.

- `stet sign` asks for two signatures when the fact has a title: one for the text, one for the title.
- The device must know Ed25519. AWS KMS does (`ECC_NIST_EDWARDS25519`), Google Cloud KMS does in software. Azure Key Vault does not list it.
- A program for AWS KMS, not tested by us:

```text
#!/bin/sh
f=$(mktemp) && trap 'rm -f "$f"' EXIT && cat > "$f"
aws kms sign --key-id alias/jane --message-type RAW --signing-algorithm ED25519_SHA_512 --message "fileb://$f" --query Signature --output text
```

An account of the agent that may call the service can sign too. Give that right to the person only.

## Keys that do not work

| Message | Why | Do this |
|---|---|---|
| `this is an SSH key` | Stet does not read SSH keys and does not use the SSH agent | `stet person keygen` |
| `this key has a password of another program` | Stet opens only its own | Open it there, then `stet person lock` |
| `there is no terminal to ask on` | The key has a password, and a script or an agent runs the command | The person runs it in a terminal |
| `wrong password, or the key file is damaged` | Three tries, then nothing is signed | Try again. A lost password cannot be found again: `stet person replace` |
| `this is a public key` | `--key` needs the private key | the other file |
| `no key arrived` | The program before the pipe printed nothing | run it alone first, in a terminal where no one else looks |
| `private key must be Ed25519` | A key of another kind | `stet person keygen` |

## When something happens

| What happened | What the person does |
|---|---|
| New computer | Take the same key along, or make a new one: `stet person replace person:<email> --pub <new public.pem>`. The facts that they signed stay valid |
| Key or password lost, not stolen | A new key and `stet person replace`, run by a person who may change `.stet/people.yml` |
| A person leaves | `stet person leave person:<email>`. The facts that they signed stay valid until they expire. Look at the list that it shows first |
| Key stolen | `stet act stop`, then `stet person revoke person:<email>`: the key stops at once, also for what it signed before. Another person signs these facts again. Approvals that were given live 24 hours at most |
| The person is in `signed_by` of a mandate | Stet denies each call under it. New key: the person signs it again. The person left: a new mandate with another person |
| The person is in `approvers` of a mandate | The old key can approve until there is a new mandate, signed again. After `revoke` it approves nothing in this folder. An agent with a certificate needs a new one for a new mandate |
| Only one person is listed | `stet person list` warns. List a second one before you need it |
| No internet | Checks go on until the revocation list is due (`next_update`). Then each check with `--cert` denies, on purpose |

## A company that manages the computers

With Claude Code, a company can install the check so that a user or a project cannot turn it off: `examples/claude-code/` in the repository has the settings, the hook and the list of what we tried against it. Other tools: put `stet gateway` on a server, outside of the agent's computer (`gateway.md`).
