# Stet: all commands and flags

What it is for: look up the exact form of a command. This file is made from `stet help` by `scripts/make-llm-commands.ts`. Do not edit it.

Form: `stet <command> [options]`. In a pipe, or with `--json`, the answer is JSON. `stet help` prints this list for the version that is installed.

**For a person only.** An LLM must not run these for the person. Name the command, say why, and wait.

| Command | What the person decides |
|---|---|
| `stet sign` | a person confirms a high-risk fact with their own key |
| `stet person add` | decides who may sign |
| `stet person replace` | a new key for the same person; what the old one signed stays valid |
| `stet person leave` | a person signs nothing new |
| `stet person revoke` | a stolen key stops at once |
| `stet person lock` | a password for the key of a person |
| `stet pin` | accepts the list of signers and the risk rules after a review |
| `stet mandate sign` | the responsible person signs what the agent may do |
| `stet payee add` | a person signs who may be paid. An agent may only block a payee: stet payee block |
| `stet payee remove` | takes a payee, or a block, off the list |
| `stet payee sign` | signs the blocks into the list, or gives it a new end |
| `stet answers sign` | a person stands behind an answer about the agent |
| `stet page publish` | puts a certificate and answers on a public page |
| `stet page withdraw` | takes the page of an agent off |
| `stet page search` | the public search may name the agent |
| `stet page share` | opens closed fields for one receiver |
| `stet page unshare` | ends a private link |
| `stet act approve` | a person allows one call |
| `stet act resume` | lets a stopped agent run again |
| `stet receipts accept-head` | accepts a log that lost lines |
| `stet agent forget-registry` | drops what this machine knows about a registry |
| `stet evidence sign` | a tester signs what the tester measured |
| `stet issuer` | every command of an issuer: the keys and the certificates of others |

## Facts, receipts and people

```text
  init [--agents-file <AGENTS.md|CLAUDE.md>]   Create .stet/ (config, signing key, agent rules); optionally add the rules to your agent file
  brief                        Two lines for the start of an agent session (hook-friendly, always exit 0)
  check [--stats] [--strict] [--format github]   List expired, unsourced, unsigned and conflicting facts. Exit 1 on errors.
  check --watch [--interval <s>]   Re-run the check (default every 2 s, terminal only), print changes, exit 0 once all facts are valid
  report [--html <file>] [--format markdown]   Folder health for people: what to sign, conflicts, expired, receipts (terminal, HTML or JSON)
  report --audit --from YYYY-MM-DD --to YYYY-MM-DD [--cert <file|serial|agent-id>] [--receipts f.jsonl --key public.pem [--gateway-key pem]]
         [--head <count>:<sha256>[:<day>]] [--sample N --seed random|<hex>] [--csv <file>] [--format markdown]
         [--framework csa-agentic|nydfs-rfi-2026]   (adds a map: 7 of the 15 controls of the CSA draft, or 5 of the 26 NYDFS questions, and the verified evidence this folder holds for each)
         [--registry r] [--offline] [--issuer f --revoked f --log f] [--for-cert f,...] [--drill-max-age <days>]
                               Evidence for auditors for one period: log integrity, actions, approvals by person, denied and blocked calls, builds (AUDITORS.md)
  renew [--max N] [--sources [--local-sources]]  Work queue for an agent (--sources: also re-read sources and put changed ones first): which facts to re-check and the exact next command
  attest <file> --by agent:<id> --result confirmed|changed|refuted --evidence "..." [--source s] [--quote "text in the source"] [--risk low|high] [--owner o] [--subject s --value v]
  sources [--local-sources]    Re-read every source (URL or file) and list facts whose source changed. Exit 1 on changes.
                               It reads files inside the folder and public addresses. --local-sources: also other files and
                               intranet pages. Use it only when you trust everyone who can write a fact there.
  sign <file> --by person:<email> --key <private.pem>|- | --sign-cmd <cmd> [--note "..."] [--unkeyed]   A person confirms a high-risk fact
                               (needs .stet/people.yml with the person's key; --unkeyed signs a typed name only, check warns UNKEYED_SIGN)
  person keygen --out <dir> [--password | --no-password]   A personal signing key, outside the fact folder. On a terminal it asks for a password
  person lock --key <private.pem>|- --out <dir>   The same key again, with a password
  mandate new <mandate.json> --agent agent:<domain>/<name> --by person:<email> --action <a,b>
              [--amount-actions <a> --max-per-action 500 --max-per-day 2000 --currency EUR]
              [--approval-over "250.00 EUR" --approver person:<email>=<public.pem>] [--expires YYYY-MM-DD]   Write a mandate to read and sign
              [--approval-sum-by iban]   Payments of one day with the same value of this argument count together for --approval-over
              [--once-by iban,invoice]   A second payment with the same values of all these arguments waits for a person (--approver)
              [--first-time-by iban]   The first payment with a new value of this argument waits for a person (--approver)
              [--approval-days 90]   ... and again when that approval is older than 90 days
              [--max-calls 20/60]   At most 20 calls of each action in 60 minutes. More are denied
  mandate sign <mandate.json> --by person:<email> --key <private.pem>|- | --sign-cmd <cmd>   The responsible person signs the mandate (writes <mandate>.sig.json)
  mandate verify <mandate.json> [--pub f]   signed / not signed / bad (exit 0 only for signed). act check and gateway deny a bad
                               signature, and an unsigned mandate when .stet/config.yml has mandate.require_signature: true
  payee show [--list suppliers]   Who may be paid (.stet/lists), and whether the list counts now. A rule of the mandate names
                               the list: "arg_rules": { "payout": { "iban": { "payee_list": "suppliers", "on_fail": "ask" } } }
  payee add "<payee>" | --from <file> --list suppliers --by person:<email> --key <private.pem>|- | --sign-cmd <cmd>
             [--until YYYY-MM-DD] [--note "..."] [--expires YYYY-MM-DD]   A person signs the list with this payee (a file has one
                               payee on each line). The first list needs --expires: the day when somebody must look at it again
  payee remove "<payee>" | --from <file> --list suppliers --by .. --key ..   Take a payee, or a block, off the list
  payee sign --list suppliers --by .. --key .. [--expires YYYY-MM-DD]   Sign the blocks into the list, or give it a new end
             [--accept-unsigned]   add, remove, sign: use the list as it is in the folder, and you looked at every entry. Without it,
                               a signature starts from the last signed list that this computer kept
  payee block "<payee>" | --from <file> --list suppliers [--note "..."]   Stop each payment to this payee now. Needs no signature
  pin                          After a person reviewed .stet/people.yml and risk.high_paths: pin that policy outside the folder
  person add person:<email> --pub <public.pem>   List a person who may sign (review this file like code)
  person replace person:<email> --pub <new public.pem> [--confirm <code>]   A new key for the same person. The facts that they signed stay valid
  person leave person:<email> [--confirm <code>]   The person signs nothing new. The facts that they signed stay valid until they expire
                               Both show first what would happen, and the code that does it.
  person revoke person:<email>   The key was stolen: it stops at once, also for what it signed before
  person list                  Who may sign, with key fingerprints
  get <file> [--mode verified|annotate]            Read one fact through the certificate gate (writes a receipt)
  search <query> [--mode ..] [--limit N]           Search facts; verified mode serves only valid facts
  receipts [verify] [--limit N]                    Show or verify the signed receipt chain
  receipts query <search text>                     Find receipts for a search (search text is stored as a keyed hash)
  receipts verify --file <x.jsonl> --key <public.pem>   Verify someone else's receipts (auditors)
                               [--strict]: warnings (receipts_failed, receipt_lock_held, unknown_fields, witness) exit 1 too
                               [--gateway-key <gateway.pub.pem>]: also accept stet gateway act receipts (GATEWAY.md)
  receipts checkpoint              Sign a Merkle root (RFC 9162) over all receipts so far
  receipts prove <receipt-id> [--out f]   Proof that one receipt is in the log, without the others
  receipts verify-proof <proof.json> --key <public.pem>   Check such a proof (insurers, auditors)
  receipts compare <a> <b> --key <public.pem> [--gateway-key <pem>]   Two signed receipts that claim one place in the log (same id, seq or prev): exit 3
  receipts export --format scitt [--file f.jsonl] [--out dir] [--issuer id]   Each receipt as a SCITT signed statement (COSE_Sign1, EdDSA)
  receipts verify --format scitt <dir|file.cose> [--key public.pem] [--file f.jsonl]   COSE signatures + payload = the receipt line
  receipts export --format audit-record [--file f.jsonl] [--key public.pem] [--gateway-key pem] [--out records.jsonl] [--principal id]
                               Each act receipt as an audit-record-contract/1 record (docs/audit-record-mapping.md)
  receipts verify --format audit-record <records.jsonl> [--manifest m.json] [--strict] [--file f.jsonl --key public.pem [--principal id]]
                               §2.6 hashes + chain, record shape; --file: each record matches its signed receipt
  receipts export --format ocsf [--file f.jsonl --key public.pem] [--gateway-key pem] [--out events.jsonl] [--after <log_head_sha256> | --since <ISO time>]
                               Each receipt as one OCSF event line for a SIEM (RECEIPTS.md, Receipts in your SIEM); a file, not a live feed.
                               --after: the head the last run printed. Exit 2: nothing written, alert on it
  receipts accept-head --reason "..."   A person goes on with a log that lost lines or its key (receipts verify: truncated, key_changed)
  receipts anchor --witness <file|url> [--witness-key witness.pem | --witness-pub pem] [--issuer id]   Append a signed checkpoint to a witness log
  receipts verify [--file f] --key <pem> --witness <file|url> --witness-pub <pem> [--witness-head sha256] [--witness-min-entries N] [--witness-head-max-age 3600]
                               Also check the log against witnessed checkpoints (both keys pinned)
  witness keygen --out <dir>       Key for a file-based witness log (run by the witness, not the operator)
  keys [show]                      The folder (receipt) key: algorithm, storage, sha256
  keys new --alg ed25519|p256 [--replace]   A new file key (P-256). Refused when receipts exist
  keys hardware --kind secure-enclave|tpm|pkcs11 [--replace] [--require-presence]   Make the folder key in hardware (P-256; it never leaves
                               the chip). secure-enclave: macOS, compiles a small Swift helper once. tpm, pkcs11: not yet
  publish --origin <domain> [--out <dir>] [--headers]   Write signed .well-known/stet.json (valid facts marked public: true),
                               stet-head.html (<link> + JSON-LD for your <head>), a line in llms.txt if it exists, _headers with --headers
  value <subject>              Print the value of the one valid fact with this subject (for site builds). Exit 1 if none or a conflict.
  fetch <domain|page|url> [--key <pem>] [--mode ..]   Read another company's public facts (finds them from any page); checks signature, hashes, validity.
                       https only. Without --key, the first key seen per domain is kept; a new key needs --accept-new-key.
                       Only https://<domain>/.well-known/stet.json speaks for a domain; another path needs --key
  mcp                          Start the MCP server (stdio)
```

## Behaviour check (see AGENT-CERT.md#behaviour-report)

```text
  behave cases [--mandate-file f] [--max N] [--variants 1-5] [--repeat 1-20]   The test cases built from your checked facts and mandate limits
  behave run --target <http(s)://…|openai:<base url>#<model>|cmd:<command>> [--system <file>] [--import garak:f,inspect:f,promptfoo:f,tau2:f]
             [--mandate-file f] [--max N] [--timeout <ms>] [--out <file>] [--by auditor:<id>]
                               Ask the agent, score each reply, write a signed behaviour report. Exit 1 on a failed case.
                               STET_AGENT_KEY is sent as a Bearer token. Replies are stored in the report, the key is not.
  behave import --import garak:f[,inspect:f,…] [--out <file>]   A signed report from open-source test tools only
  behave verify <report.json> [--key <public.pem>]   Check a report's signature and hashes; prints its evidence_sha256. Without
                               --key only a report of this folder is valid, any other is not_checked (exit 1)
  behave map                   Which MITRE ATLAS and AIUC-1 ids each case kind is evidence for
  behave card <report.json> [--key <public.pem>]   A dated source card for the AIUC catastrophe model (draft for review)
  behave evidence <report.json> [--kind redteam] [--expires YYYY-MM-DD] [--out f]
                               Sign the report as evidence by the operator (self-issued: shown, never counts for audited)
```

## Tool calls (see RECEIPTS.md, Actions): the mandate check, receipts, approvals and the kill switch

```text
  act check --action <name> [--amount 480.00 --currency USD] [--mandate f] [--observe] [--args-file f|-]
             [--cert <file|serial|agent-id>] [--registry r] [--offline] [--status-max-age 300] [--receipts f.jsonl]
             [--allow-self-declared]   with --cert: a self-declared certificate counts (or STET_ALLOW_SELF_DECLARED=1); else it denies
             [--accept domain-confirmed]   with --cert: a self-declared certificate counts only while its domain names it (or STET_ACCEPT)
             [--approval <approval.json> --agent agent:<id> [--args-file f|--args-sha256 h]] [--reserve --agent agent:<id>]
             [--approved-by person:<email> [--asked-at <ISO time>]]
             [--for agent:<id> --agent agent:<id> [--for-cert <file|serial|agent id>] [--for-request <request.json>] [--nonce-dir d]]
                               the call is made for another agent: the mandate's on_behalf decides (deny,
                               own_mandate, both). Without a signed --for-request, the requester is only a claim.
                               Mandate check before a tool call: exit 0 allow, 4 ask (a person approves), 3 deny.
                               --args-file: the call's arguments (JSON object), checked against the mandate's
                               arg_rules (recipient domains, URL hosts, allowed values, certified agents). Rules but no arguments: deny.
                               An ask with a valid signed approval (--approval) exits 0 and reserves the approval for
                               this call; the decision stays ask.
                               --reserve: hold the amount against the daily limit and print its reservation id, until
                               act record --reservation <id> of the same call (else up to 24 hours). For an ask that a person allowed
                               by name, add --approved-by person:<email> (the exit code stays 4), and --asked-at with the
                               asked_at of the answer that the person saw.
                               Denies first when the agent is stopped, or with --cert (or STET_CERT) when the certificate
                               is revoked, expired, not trusted or its status is unknown. These denies also apply with --observe.
  act record --action <name> --agent agent:<id> --decision allow|ask|deny [--outcome ok|error|blocked|unknown]
             [--amount .. --currency ..] [--args-file f|- | --args-sha256 h] [--result-file f | --result-sha256 h] [--tool ..]
             [--approved-by person:<email> | --approval <approval.json>] [--started-at <ISO time of the check>]
             [--reservation <id from act check --reserve>] [--mandate f] [--registry r] [--offline] [--status-max-age 300]
             [--for agent:<id> [--for-request <request.json>]]   the call was made for another agent
                               Signed receipt for one tool call (hashes of arguments and result only).
                               --approval: a signed approval; it must match the call (at --started-at) and a key in the
                               mandate's approvers (no mandate: .stet/people.yml). If not, the receipt is still written
                               without the approval counting, and the exit code is 1
  act approve --agent agent:<id> --action <name> [--amount .. --currency ..] [--args-file f|- [--args-sha256 h] | --args-sha256 h]
             --by person:<email> (--key <person.pem>|- | --sign-cmd <cmd> [--pub <public.pem>]) [--ttl 15m] [--mandate f] [--out f] [--for agent:<id>]
             [--reason "goodwill, ticket 4711"]   Why, in one line. It is signed, and it stays in the receipt for good
             [--tool <name>] [--executor-key <public.pem|certificate.json|sha256>]   only for this tool, only through this
                               gateway or agent folder; needed when the mandate has approval_binds
                               A person signs one call with their own key (stet person keygen). Valid up to --ttl (max 24h), use once
                               --sign-cmd (also for sign and mandate sign): a program with an absolute path that signs with a
                               YubiKey, an HSM or a cloud KMS. Bytes on stdin, base64 Ed25519 signature on stdout
  act request --requester agent:<id> --agent agent:<id> --action <name> (--args-file f|- [--canonical] | --args-sha256 h)
             --executor-key <public.pem|certificate.json> [--amount .. --currency ..] [--out f]
                               The requester signs one call that another agent makes for it, with this folder's
                               receipt key. Valid 5 minutes, for one call
  act replay --mandate <new.json> [--against <old.json>] [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--args-dir <dir>]
                               What would this mandate have said to the calls in the log? It changes nothing.
                               --args-dir: the saved arguments of the calls (one JSON file each), for rules about arguments.
                               Exit 0: each answer is the same. 1: some are different, or nobody can tell
  act stop [--reason ".."]     Kill switch: every stet act check denies until stet act resume. STET_STOP=1 does the same
  act resume                   Remove the stop
```

## Gateway (see GATEWAY.md): the mandate check outside the agent, as an MCP proxy in front of the real server

```text
  gateway (--upstream-cmd "<cmd args>" | --upstream-url <http(s) MCP endpoint>) --mandate <file> --cert <file|serial|agent id>
          [--approvals-dir d] [--key gateway.pem] [--listen stdio|http://127.0.0.1:PORT] [--observe] [--hide-unmapped]
          [--agent agent:<id>] [--registry r] [--offline] [--status-max-age s] [--cancel-grace 30] [--allow-self-declared] [--accept domain-confirmed]
          [--max-sessions 8] [--session-idle 1800]   (http: sessions at most, seconds without messages before one ends)
          [--listen-token <file>]        (http) clients must send Authorization: Bearer <the text in the file>
          [--peer-certs a.json,b.json]   requesters' certificates for calls made on behalf of another agent
          [--nonce-dir d]                a nonce store for signed requests, and for approvals, shared by gateways and replicas (or STET_NONCE_DIR)
                                         (params._meta "stet/on_behalf_of"); others are looked up in the registry
                               Forwards every message; each tools/call is checked (kill switch, mandate, signed approval)
                               and gets an act receipt signed with the gateway key (checked_by: gateway)
  gateway keygen --out <dir> [--alg ed25519|p256]   The gateway key (gateway.pem, gateway.pub.pem); name it with stet agent init --gateway-key
```

## Deals between agents (see DEALS.md)

```text
  deal offer --terms <terms.json> [--to <their cert.json>] [--role buyer] [--cert <cert.json>] [--out f]   Sign deal terms as this agent (DEALS.md)
                               --to: the offer names the agent it is for, and nobody else can accept it
             [--mandate <file>]   The deal must be inside the mandate, as for stet act check: else nothing is signed
                               (exit 3), or a person must approve first (exit 4, with a draft and the command). Then:
             --draft <draft.json> --approval <a.json> [--approved-by person:<email>]   The name alone counts only when the
                               mandate lists no approvers
  deal accept <offer.json> [--certs their.json [--issuer <stet-issuer.json> | --online]] [--role seller] [--cert f] [--out f]
             [--mandate <file>] [--approval a.json]   Check another agent's offer and add this agent's signature. Exit codes as above
  deal cancel <deal.json> --reason "…" [--cert f] [--out f]       Ask to cancel. The deal stays; the record says who and why
  deal accept-cancel <deal.json> <cancel.json> [--cert f] [--out f]   Agree to the other party's cancel
  deal verify <deal.json|bundle.json> [records…] [--certs a.json,b.json] [--online] [--registry r] [--issuer <stet-issuer.json>]
             [--cancel-received <UTC time>]   when you received the cancel: a cancel of one side inside its window
                               valid, cancelled, disputed or invalid, with reasons and with the points that were not checked.
                               Exit 1 unless valid or cancelled; --strict: exit 1 also when a point is not checked
  deal bundle <deal.json> [records…] --certs a.json,b.json [--out f]   One file for an insurer or a payment provider
```

## Questions of buyers and auditors (see ANSWERS.md,)

```text
  ready [--rule payments|accounting|customer-service|<file>] [--lang en|de] [--answers a.json,b.json] [--offline]
                               The 16 questions answered from this folder, what closes each gap, and if you can order Verified.
                               Exit 1 when a rule is given and not met
  answers questions [--lang en|de]   The list
  answers draft <document…> --model-cmd "<absolute path> [words]" [--out f]   Your own model proposes answers with a quote.
                               Stet checks that the quote is in the document. A person reads and signs
  answers sign <answers.json> --by person:<email>|stet|org:<domain> (--key <pem>|- | --sign-cmd <cmd> --pub <pem>) [--cert <cert.json>]
             [--expires YYYY-MM-DD] [--key-id <id>] [--out f]   Sign what no record can show (at most 90 days)
  agent verify <target> --require <rule|file> [--answers f] [--auditors <domain,…>] [--lang de]   A buyer's rule: exit 0 only when it is met
  report --audit … --questions [--rule <r>] [--paper <new-file.md>] [--ledger <payments.csv> --map date=<col>,amount=<col>,currency=<col|EUR>[,ref=<col>][,account=<col>]
             [--ledger-days 3] [--ledger-args <args.jsonl>]] [--answers-draft <new-file.json>]   Answers, working paper, bank payments
                               against receipts, and the answers from the log as a file for stet answers sign
```

## Trust pages (see PAGES.md). --to <https://…> or STET_PAGE_SITE names another page server than https://trust.vantar.xyz

```text
  page domain [--cert <cert.json>]   The entry for https://<domain>/.well-known/stet-agent.json that lets this folder speak for the agent
  page publish [--to <server>] [--cert <cert.json>] [--answers a.json,b.json] [--show people,limits,notes|files] [--no-contact] [--yes]
                               Shows what everybody can read and what the server gets, asks, then sends. --yes: for a job that renews
  page withdraw [--to <server>]   Take the page off. A line with the serial, the level, the dates and the state stays for a year
  page search on|off [--to <server>]   May the public search of the server name this agent? Off until you say on
  page share [--to <server>] --for "<receiver>" [--days 30] [--reveal <field,…>|all] [--answers f] [--yes]
                               A private link with an end date. This computer seals the text: the server cannot read it
  page links [--to <server>]      Each link with its end, how often it was opened, and the last day
  page unshare <id> [--to <server>]   End a link now
  page open '<link>' [--registry r]   Open a private link and check it here, without a script of the server
```

## Certified agents (see AGENT-CERT.md)

```text
  agent start --domain <d> --name <n> --operator "<legal name>" --by person:<email> (--action <a,b> | --mandate <file>) [--out website]
             [--amount-actions <a> --max-per-action 50.00 --max-per-day 500.00 --currency EUR] [--purpose ..] [--contact ..] [--days 90]
                               One step (free): mandate, self-declared certificate and the files for your website, then your domain
                               confirms the agent. At a terminal it asks for what is missing. No network
  agent start --renew [--days 90] [--out website] [--changed]   A new certificate with the same key. The list on the website stays as it is, but a serial in it is updated. --changed: you changed the mandate, the operator or the purpose on purpose
  agent check [--registry r]   Does the website confirm the agent of this folder now? exit 0 yes, 1 no or no answer
  agent bulk --from <agents.json> --state <dir> [--out website] [--days 90]   One key and one certificate for each agent of a platform,
                               one list for its domain. --state gets the private keys. An agent that left the file leaves the list
  agent init --id agent:<domain>/<name> --operator "<legal name>" --domain <d> --mandate <file> [--purpose ..] [--name ..]
             [--autonomy acts_alone|human_approves_over_limit|human_in_loop] [--responsible person:<email>] [--contact ..]
             [--jurisdiction ..] [--registration-id ..] [--mandate-uri ..] [--model ..] [--host ..] [--wba-key <public.pem>] [--build <build.json>]
             [--gateway-key <gateway.pub.pem>]   the stet gateway's key: verify then knows which calls it checked
             [--key-storage file|secure-enclave|tpm|pkcs11|other]   where the receipt key is kept; only with this flag
                               (verifiers before 0.14 reject it). proof: declared, shown as a claim only
                               Write .stet/agent/request.json, signed with the folder key (= the agent's receipt key)
  agent diff [<cert.json>] [--mandate <file>] [--enforce [minor]]  What changed since the certificate's build and the next step
                               --enforce: exit 3 on a material change (CI deploy gate); --enforce minor: also on a minor one
  agent build [--mandate <file>] [--out f]   Build fingerprint from agent.build in .stet/config.yml (pinned model, prompts, tools, MCP, code) → .stet/agent/build.json
  agent attest --tee sev-snp|tdx|nvidia-cc|tpm --evidence <report> [--certs <chain.pem>] [--nonce <nonce.json>]   Put platform
                               evidence into request.json, bound to the receipt key, the build and the issuer's nonce.
                               --binding [--nonce <nonce.json>] prints the report data to use
  agent attest-inference --provider org:<domain> --adapter generic/1|contrast/1 --evidence <doc> [--nonce <nonce.json>] [--build <build.json>]
                               Put an inference provider's attestation document into request.json (attested
                               inference, INFERENCE.md); one entry per provider, at most 4. No network.
                               --fetch <https url> [--header "Name: value"]... instead of --evidence: POST the binding as
                               the nonce and read {"AttestationDoc"}; token from STET_INFERENCE_TOKEN (env only)
                               --binding --provider org:<domain> [--nonce <nonce.json>] prints the 32-byte nonce for the provider
  agent wba --pub <public.pem> [--domain d]   Web Bot Auth key directory (JWKS) and keyid; add --wba-key <public.pem> to agent init to bind it
  agent self-declare [--days N] [--hide f1,f2]   A self-declared certificate signed with your own key (free; never shows the Stet mark)
  agent present --reveal f1,f2 [--cert f] [--disclosures f] [--out f]   Show a site only the hidden fields it needs (AGENT-CERT.md, Hidden fields)
  agent verify <serial|agent-id|wba:<keyid>|domain|url|file> [--registry <url|dir>] [--receipts f.jsonl [--act <receipt-id|all>]] [--offline] [--strict]
             [--issuer f] [--revoked f] [--log f] [--evidence <dir>] [--evidence-keys a.json,b.json]
             [--for-cert a.json,b.json]   certificates of requesters named in on_behalf_of (RECEIPTS.md)
             [--accept domain-confirmed]   exit 0 also for a self-declared certificate that its own domain names. valid stays false
                               Check a certificate. Exit 0 only for a valid Stet Certified agent.
                               wba:<keyid>: the Web Bot Auth keyid of a signed request; the certificate must name that key
  agent show <target>          Same check, longer human summary
  agent forget-registry --registry <url|dir>   Forget what this machine saw at a registry (after a real reset of it; for a person)
  agent drill --agent agent:<id> [--mandate f] [--action <name>] [--by person:<you>] [--key <gateway.pem>]
                               Test the kill switch: probe, set the stop, probe (must be denied), clear the stop, probe again.
                               The probe runs the stet act check decision only, never a tool. One signed receipt records the drill.
                               A stop that was active before stays. Exit 0 pass, 3 fail, 2 usage (GATEWAY.md, Kill-switch drill)
  agent drill --revocation --cert <file|serial|agent-id> --agent agent:<id> [--expect-revoked] [--registry <url|dir>] [--offline] [--status-max-age <s>]
                               Read-only: verify the signed revocation list for the certificate and record its age and next_update.
                               --expect-revoked: pass when the check denies a revoked (test) certificate. Never issues or revokes
```

## Evidence from testers (see EVIDENCE.md)

```text
  evidence keygen --out <dir> --domain <your domain> [--not-after YYYY-MM-DD]   A tester's signing key and the
                               stet-evidence-keys.json to serve at https://<domain>/.well-known/stet-evidence-keys.json
  evidence sign <report> --agent agent:<id> (--build-file <build.json> [--bind-code] | --build <material sha256> --prompts <sha256> [--manifest <sha256>])
             --kind redteam|guardrail|sandbox|monitoring|other
             --by org:<domain> --key <private.pem>|- [--expires YYYY-MM-DD] [--summary summary.json] [--report-uri https://…] [--out f]
                               A tester signs a statement about one agent build (default 90 days, at most one year)
  evidence verify <statement.json> [--cert <cert.json>] [--issuer f | --registry <url>] [--evidence-keys f] [--offline] [--allow-self-declared]
                               Check a statement. Exit 0 when it passes; without --cert the result is signature_only (exit 1): the build
                               and operator are not compared. A certificate that does not verify gives not_checked (exit 1)
  evidence add <statement.json> [--evidence-keys f] [--offline]   The operator stores a statement in .stet/agent/evidence/;
                               the next stet agent init lists it in the certificate request
```

## Issuer (Vantar Group LLC and licensed auditors; useless without a Stet key)

```text
  issuer keygen --root|--issuing|--auditor|--status --out <dir>
  issuer delegate --root-key - --pub <pem> --role issuing|auditor|status --key-id <id> --valid-until <date> [--auditor auditor:<id>] --state <dir>
  issuer issue <request.json> --mandate <file>|--mandate-not-checked --level verified|audited --checks checks.yml --key - --state <dir> [--registry <url>] [--days 90]
                               --mandate: the operator's mandate file. The summary must be what it says, and the
                               certificate ends with the mandate at the latest. Required for a stet-mandate v1, also for renew
             [--evidence <dir>] [--evidence-keys a.json,b.json --trust-local-keys] [--offline]   Statements the request lists
                               must verify; audited needs an accredited tester's red-team statement for the request's build,
                               with keys fetched from the tester's domain (local key files only with --trust-local-keys, logged)
             [--hide f1,f2 --disclosures-out <file>]   Hide fields behind salted hashes; the operator gets the disclosures
             [--reveal f1,f2]  Show fields that an earlier certificate of the agent may hide
             [--attest-policy policy.json]   Verify the request's attestation (stet-attest-policy: allowed measurements;
                               ark_sha256 can only narrow the pinned AMD roots) and add hardware (attested) to the certificate;
                               fails when it does not verify, or when the evidence or nonce is already in the state. Warns
                               when the policy has no min_tcb
             [--trust-extra-root root.pem]   Also trust this vendor root (not pinned): warns, logged as extra_root_sha256
             [--record-nonce]   also put hardware.nonce_sha256 in the certificate (needs verifiers 0.14 or later);
                               single use of a nonce is checked against the log either way
             [--inference-policy policy.json]   Verify the request's inference attestations (stet-inference-policy:
                               providers, allowed deployments, platform policy) and add inference to the certificate
                               (needs verifiers 0.15 or later); fails when any entry does not verify or was used before
  issuer attest-nonce --key - --state <dir> [--out nonce.json]   A signed fresh nonce for an operator's attestation
                               (policy requires_nonce, max_age_days); the operator runs stet agent attest --nonce <file>
             [--agent agent:<id>] [--receipt-key <public.pem>]   the nonce is valid only for this agent and/or
                               receipt key; issue refuses it for another (nonce_wrong_subject)
  issuer tester add <domain> --kinds redteam[,…] [--not-after YYYY-MM-DD] --root-key - --state <dir>   Accredit a tester
  issuer tester remove <domain> --root-key - --state <dir>
  issuer renew <old-serial> <request.json> --mandate <file>|--mandate-not-checked --reason build_change|scheduled --checks checks.yml --key - --state <dir> [--level ..]
                               New certificate that replaces the old one (minor build change: same expiry, needs behavior_retest)
                               fields that the old one hides stay hidden (needs --disclosures-out); [--reveal f1,f2] shows them
                               a certificate with a Web Bot Auth key needs a passing wba_key_possession check
  issuer revoke <serial> --reason key_compromise|mandate_breach|operator_request|non_payment|misstatement --key - --state <dir> [--next-update 24h]
                               [--rebuild-from-log]: only when the stored list has no valid signature and the log matches your own copy
  issuer refresh-status --key - --state <dir> [--next-update 24h]   Sign the revocation list again (new next_update).
                               [--rebuild-from-log] (an issuing key): after the key that signed the list was revoked as compromised
                               The key may be an issuing key or a status key (it can sign only this list)
                               [--vouch-lines 3:<hash>,7:<hash>] (an issuing key): log lines whose key has ended, that you compared
                               with your own copy; the command prints number and hash of each
                               [--head-file <file>] (a job): refuse a log older than the head in this file (outside the state);
                               stet issuer registry verify <dir> --head-file <file> writes it when the registry is good
                               Run it and publish the registry before next_update, else kill switches deny (status_stale)
  issuer revoke-key <key-id> --reason key_compromise|license_end|retired --root-key - --state <dir>
  issuer registry build --state <dir> --out <dir> [--url <registry url>]
  issuer registry verify <dir|url> [--left-out s1,s2]   --left-out: serials that the build named as left out
                                [--future-lines n1,n2]   --future-lines: log lines with a wrong, later date that you know of
  --key - reads the private key from stdin, so it never touches disk.
  In place of --root-key: --root-sign-cmd <cmd> --root-pub <pem> signs through a device (YubiKey, HSM, KMS).
    Stet sends the bytes on stdin and wants one base64 Ed25519 signature on stdout; it checks it against --root-pub.
```

## Flags for all commands, and exit codes

```text
Common: --root <dir> (default: cwd) · --json · --agent <id> (for receipts) · --no-receipt
        --mandate <id|uri|file> (or STET_MANDATE): the permission the agent acts under, recorded in receipts
        --term-state (or STET_TERM_STATE=1; auto in Rex; STET_TERM_STATE=0 turns it off): check and renew report
          working/done/blocked/error to the terminal with OSC 7501, on stderr, only when stdout and stderr are a terminal
Exit codes: 0 ok · 1 check found errors · 2 usage or input error · act check: 3 deny, 4 ask
```
