# Stet: upgrade from 0.25 to 0.26

What it is for: update Stet, and answer the questions of buyers and auditors with one command.

Nothing that you have changes: facts, keys, receipts, mandates and certificates stay as they are, and their formats too. 0.25 was not published on npm. When you come from 0.24, read `upgrade-0.25.md` first.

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
stet ready --offline
# exit 0
# shows "not_checked"
```

Run the last one in the folder of your agent.

## 2. What is new

| Task | Command |
|---|---|
| See the 16 questions of a buyer or an auditor, and what closes each gap | `stet ready` |
| Decide by your own rule if an agent of another company is good enough | `stet agent verify <agent> --require <rule>` |
| Write a mandate from flags, checked at once | `stet mandate new` |
| Say and sign what no record can show | `stet answers sign` |
| Let your own model look for quotes in your documents | `stet answers draft` |
| Compare the payments of the bank with the receipts | `stet report --audit … --ledger` |
| A working paper in English or German | `stet report --audit … --paper` |

`ready.md` has the steps.

## 3. What can look different

- `stet agent init` no longer says "send these two files" when the mandate is not signed or no person is named. It says what is missing, in `warnings`, and `next` is `stet ready`. The field `send` is there only when the request is complete.
- An amount in `human_approval_over` that is not text gives an error with an example: `"1000.00 EUR"`.
