# Stet: upgrade from 0.30 to 0.31

What it is for: update Stet, and see why a call was stopped, also months later.

Facts, keys, receipts, mandates and certificates of older versions are read as before. **Read section 3 when your certificate names a build.**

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

**The receipt says why.** Until 0.30 only the caller got the reason of a denial. Now `stet gateway` writes it into the signed receipt:

```json
{ "decision": "deny", "outcome": "blocked", "reason_code": "mandate_deny", "reason_rule": "over_action_limit" }
```

`stet report --audit` shows it under Why, and its CSV has new columns at the end.

**An approval that did not count is in the receipt.** `approvals_rejected` names the file, the name in it, and codes such as `not_an_approver` or `bad_signature`. The name is what the file claims, no proof.

**A person can say why they approve:** `stet act approve --reason "goodwill, ticket 4711"`. The text is signed and stays in the receipt for good, so no personal data. Until 0.30 the command took `--reason` and dropped it without a word.

## 3. What is different

- **Another build stops the agent.** When the certificate names a build, and the folder now names another model, tool or MCP server, `stet act check --cert` and `stet gateway` deny each call with `build_changed`. Until 0.30 only `stet agent verify --receipts` and `stet agent diff --enforce` found it. Look before you update: `stet agent diff --enforce` must end with exit 0. Any other exit: correct the build, or get a new certificate first. This is also so for `code: { commit: auto }` in a folder where git gives no answer: that build does not compute.
- **An order for a changed build needs one more step**: `certificate.md`, section 6.
- **`stet act approve` refuses a flag that it does not read** (exit 2, nothing is signed). A script with an extra flag needs a correction.
- **An older version of Stet refuses an approval with `reason`** (`unknown field`). Use `--reason` only when the gateway, the hooks and those who check your receipts have 0.31.
