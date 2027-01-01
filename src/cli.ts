#!/usr/bin/env bun
import { block, clean, command, joined, json, md, mdCode, message, ours, pad, paste, print, printJson, printValue, raw, say, shellFlag, shellWord, show, warn, whole, type Shown } from "./show";
import { AmbiguousJson, parseSigned } from "./strict-json";
import { appendFileSync, closeSync, constants, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, realpathSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { attest, attestRisk, factText, sign, StetError, wasHighRisk, type AttestResult } from "./attest";
import { tellPerson } from "./terminal";
import { check, stats, type Finding } from "./check";
import { ignoreKeys, ignoreLines, loadConfig, stetDir, writeDefaultConfig } from "./config";
import { acceptLog, ensureKeys, readReceiptLines, readReceipts, receiptText, verifyLines, verifyReceipts, writeReceipt, factRef } from "./receipts";
import { shownUrl } from "./net";
import { buildFactsDoc, fetchVerified, LLMS_LINE, writeDiscovery, writeFactsDoc } from "./publish";
import { conflictedPaths } from "./check";
import { factValidity } from "./validity";
import { renewQueue, sourceTask } from "./renew";
import { buildReport, renderHtml, renderMarkdown, renderText } from "./report";
import { brief } from "./brief";
import { checkSources, drifted, sourceFingerprint } from "./sources";
import { AGENT_RULES, withRules } from "./rules";
import { appendInside, makeDir, openInside, readKey, refuseLinks, writeInside, writeSecret } from "./safefs";
import { factMeta, metaHash } from "./meta";
import { askedPath, factPath, readFact, readFactText, scan } from "./scan";
import { checkHead, folderId, folderKeySha, keepPin, pathPinned, pinWarning, policyProblem, readHead, writePin } from "./anchor";
import { WBA_DIRECTORY_PATH, wbaDirectory, wbaDirectoryUrl } from "./wba";
import { getFact, searchFacts, type Mode } from "./serve";
import { addDays, today } from "./spec";
import { buildRequest, certCheckFacts, guessWarnings, issueIntoState, renewIntoState, serialOfRequest, type RenewReason, LEVEL_LABEL, parseChecks, requestPath, selfDeclare, verifyRequest, writeRequest, type AgentCert, type AgentRequest, type Autonomy, type CertCheck, type MandatePart } from "./agentcert";
import { verifyDocument, verifyTarget, applyStrict } from "./agentverify";
import { domainSays } from "./domainagent";
import { BuildError, archivePath, buildManifest, buildPath, changeVerdict, diffManifests, dirtyWhy, loadBuildInput, mandateHash, manifestProblems, writeManifest, type BuildChange, type BuildManifest } from "./build";
import { delegate, KEY_STILL_GOOD, keepHead, keygen, keyRevocationNotes, parseNextUpdate, refreshRevocations, revokeCert, revokeKey, UncoveredLines, type CertRevokeReason, type KeyRevocation, type KeyRole } from "./issuer";
import { randomBytes, X509Certificate } from "node:crypto";
import { attestPolicyProblems, minTcbWarning, splitPem } from "./tee";
import { inferenceHostDataWarnings, inferenceIssueText, inferenceMinTcbWarnings, inferencePolicyProblems, MAX_REQUEST_BYTES, parseStrictJson } from "./inference";
import { isPinnedArk } from "./tee-roots";
import { canonical, generateEd25519, generateP256, keyFingerprint, publicKeyAlg, publicPem, publicPemOf, samePublicKey, sha, type SigningKey } from "./keys";
import { loadPrivateKey } from "./loadkey";
import { addPerson, loadPeople, peoplePath } from "./people";
import { gatewayPemOfFolder, publicKeyPemOfFolder } from "./folderkeys";
import { DECISION_COMMANDS, flagValueProblems, KNOWN_FLAGS, NO_VALUE_FLAGS, suggestFlag } from "./flags";
import { readStdin } from "./stdin";
import { missedStop, stopRequest } from "./stopargs";
import { mandateFileProblem, mandateSigStatus, mandateToSign, signMandate } from "./mandatesig";
import { hasFolderKey, pseudonym, queryHmac } from "./privacy";
import { hardwarePath } from "./hwkeys";
import { buildRegistry, isUrl, verifyRegistry } from "./registry";
import type { PageAction, PageRequest, Show } from "./page";
import { trustRoots } from "./trust";
import { processReporter, type TermStateReporter } from "./termstate";
import { checkState, renewState, watchUntilValid } from "./watch";
import { buildCases, buildReport as buildBehaviorReport, sourceCard, withRepeats, withVariants, describeTarget, importExternal, loadLimits, parseImports, parseTarget, reportSha, runCases, suggestedCheck, verifyReport, type BehaviorReport } from "./behave";

const VERSION = "0.31.1";

const HELP = `stet ${VERSION} — certificates for the facts your AI agents use

Usage: stet <command> [options]   (JSON output when piped or with --json)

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
                               (0.24) It reads files inside the folder and public addresses. --local-sources: also other files and
                               intranet pages. Use it only when you trust everyone who can write a fact there.
  sign <file> --by person:<email> --key <private.pem>|- | --sign-cmd <cmd> [--note "..."] [--unkeyed]   A person confirms a high-risk fact
                               (needs .stet/people.yml with the person's key; --unkeyed signs a typed name only, check warns UNKEYED_SIGN)
  person keygen --out <dir> [--password | --no-password]   A personal signing key, outside the fact folder. On a terminal it asks for a password
  person lock --key <private.pem>|- --out <dir>   (0.25) The same key again, with a password
  mandate new <mandate.json> --agent agent:<domain>/<name> --by person:<email> --action <a,b>
              [--amount-actions <a> --max-per-action 500 --max-per-day 2000 --currency EUR]
              [--approval-over "250.00 EUR" --approver person:<email>=<public.pem>] [--expires YYYY-MM-DD]   (0.26) Write a mandate to read and sign
              [--approval-sum-by iban]   (0.28) Payments of one day with the same value of this argument count together for --approval-over
              [--once-by iban,invoice]   (0.28) A second payment with the same values of all these arguments waits for a person (--approver)
              [--first-time-by iban]   (0.32) The first payment with a new value of this argument waits for a person (--approver)
              [--approval-days 90]   (0.32) ... and again when that approval is older than 90 days
              [--max-calls 20/60]   (0.32) At most 20 calls of each action in 60 minutes. More are denied
  mandate sign <mandate.json> --by person:<email> --key <private.pem>|- | --sign-cmd <cmd>   The responsible person signs the mandate (writes <mandate>.sig.json)
  mandate verify <mandate.json> [--pub f]   signed / not signed / bad (exit 0 only for signed). act check and gateway deny a bad
                               signature, and an unsigned mandate when .stet/config.yml has mandate.require_signature: true
  payee show [--list suppliers]   (0.32) Who may be paid (.stet/lists), and whether the list counts now. A rule of the mandate names
                               the list: "arg_rules": { "payout": { "iban": { "payee_list": "suppliers", "on_fail": "ask" } } }
  payee add "<payee>" | --from <file> --list suppliers --by person:<email> --key <private.pem>|- | --sign-cmd <cmd>
             [--until YYYY-MM-DD] [--note "..."] [--expires YYYY-MM-DD]   (0.32) A person signs the list with this payee (a file has one
                               payee on each line). The first list needs --expires: the day when somebody must look at it again
  payee remove "<payee>" | --from <file> --list suppliers --by .. --key ..   (0.32) Take a payee, or a block, off the list
  payee sign --list suppliers --by .. --key .. [--expires YYYY-MM-DD]   (0.32) Sign the blocks into the list, or give it a new end
             [--accept-unsigned]   add, remove, sign: use the list as it is in the folder, and you looked at every entry. Without it,
                               a signature starts from the last signed list that this computer kept
  payee block "<payee>" | --from <file> --list suppliers [--note "..."]   (0.32) Stop each payment to this payee now. Needs no signature
  pin                          After a person reviewed .stet/people.yml and risk.high_paths: pin that policy outside the folder
  person add person:<email> --pub <public.pem>   List a person who may sign (review this file like code)
  person replace person:<email> --pub <new public.pem> [--confirm <code>]   (0.25) A new key for the same person. The facts that they signed stay valid
  person leave person:<email> [--confirm <code>]   (0.25) The person signs nothing new. The facts that they signed stay valid until they expire
                               Both show first what would happen, and the code that does it.
  person revoke person:<email>   (0.25) The key was stolen: it stops at once, also for what it signed before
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
  keys new --alg ed25519|p256 [--replace]   A new file key (P-256 since 0.13). Refused when receipts exist
  keys hardware --kind secure-enclave|tpm|pkcs11 [--replace] [--require-presence]   Make the folder key in hardware (P-256; it never leaves
                               the chip). secure-enclave: macOS, compiles a small Swift helper once. tpm, pkcs11: not yet
  publish --origin <domain> [--out <dir>] [--headers]   Write signed .well-known/stet.json (valid facts marked public: true),
                               stet-head.html (<link> + JSON-LD for your <head>), a line in llms.txt if it exists, _headers with --headers
  value <subject>              Print the value of the one valid fact with this subject (for site builds). Exit 1 if none or a conflict.
  fetch <domain|page|url> [--key <pem>] [--mode ..]   Read another company's public facts (finds them from any page); checks signature, hashes, validity.
                       https only. Without --key, the first key seen per domain is kept; a new key needs --accept-new-key.
                       Only https://<domain>/.well-known/stet.json speaks for a domain; another path needs --key (0.24)
  mcp                          Start the MCP server (stdio)

Behaviour check (see AGENT-CERT.md#behaviour-report):
  behave cases [--mandate-file f] [--max N] [--variants 1-5] [--repeat 1-20]   The test cases built from your checked facts and mandate limits
  behave run --target <http(s)://…|openai:<base url>#<model>|cmd:<command>> [--system <file>] [--import garak:f,inspect:f,promptfoo:f,tau2:f]
             [--mandate-file f] [--max N] [--timeout <ms>] [--out <file>] [--by auditor:<id>]
                               Ask the agent, score each reply, write a signed behaviour report. Exit 1 on a failed case.
                               STET_AGENT_KEY is sent as a Bearer token. Replies are stored in the report, the key is not.
  behave import --import garak:f[,inspect:f,…] [--out <file>]   A signed report from open-source test tools only
  behave verify <report.json> [--key <public.pem>]   Check a report's signature and hashes; prints its evidence_sha256. Without
                               --key only a report of this folder is valid, any other is not_checked (exit 1, 0.24)
  behave map                   Which MITRE ATLAS and AIUC-1 ids each case kind is evidence for
  behave card <report.json> [--key <public.pem>]   A dated source card for the AIUC catastrophe model (draft for review)
  behave evidence <report.json> [--kind redteam] [--expires YYYY-MM-DD] [--out f]
                               Sign the report as evidence by the operator (self-issued: shown, never counts for audited)

Tool calls (see RECEIPTS.md, Actions): the mandate check, receipts, approvals and the kill switch
  act check --action <name> [--amount 480.00 --currency USD] [--mandate f] [--observe] [--args-file f|-]
             [--cert <file|serial|agent-id>] [--registry r] [--offline] [--status-max-age 300] [--receipts f.jsonl]
             [--allow-self-declared]   (0.24) with --cert: a self-declared certificate counts (or STET_ALLOW_SELF_DECLARED=1); else it denies
             [--accept domain-confirmed]   with --cert: a self-declared certificate counts only while its domain names it (or STET_ACCEPT)
             [--approval <approval.json> --agent agent:<id> [--args-file f|--args-sha256 h]] [--reserve --agent agent:<id>]
             [--approved-by person:<email> [--asked-at <ISO time>]]
             [--for agent:<id> --agent agent:<id> [--for-cert <file|serial|agent id>] [--for-request <request.json>] [--nonce-dir d]]
                               (0.15) the call is made for another agent: the mandate's on_behalf decides (deny,
                               own_mandate, both). Without a signed --for-request, the requester is only a claim.
                               Mandate check before a tool call: exit 0 allow, 4 ask (a person approves), 3 deny.
                               --args-file: the call's arguments (JSON object), checked against the mandate's
                               arg_rules (recipient domains, URL hosts, allowed values, certified agents). Rules but no arguments: deny.
                               An ask with a valid signed approval (--approval) exits 0 and reserves the approval for
                               this call; the decision stays ask.
                               --reserve: hold the amount against the daily limit and print its reservation id, until
                               act record --reservation <id> of the same call (else up to 24 hours). For an ask that a person allowed
                               by name, add --approved-by person:<email> (the exit code stays 4), and (0.28) --asked-at with the
                               asked_at of the answer that the person saw.
                               Denies first when the agent is stopped, or with --cert (or STET_CERT) when the certificate
                               is revoked, expired, not trusted or its status is unknown. These denies also apply with --observe.
  act record --action <name> --agent agent:<id> --decision allow|ask|deny [--outcome ok|error|blocked|unknown]
             [--amount .. --currency ..] [--args-file f|- | --args-sha256 h] [--result-file f | --result-sha256 h] [--tool ..]
             [--approved-by person:<email> | --approval <approval.json>] [--started-at <ISO time of the check>]
             [--reservation <id from act check --reserve>] [--mandate f] [--registry r] [--offline] [--status-max-age 300]
             [--for agent:<id> [--for-request <request.json>]]   (0.15) the call was made for another agent
                               Signed receipt for one tool call (hashes of arguments and result only).
                               --approval: a signed approval; it must match the call (at --started-at) and a key in the
                               mandate's approvers (no mandate: .stet/people.yml). If not, the receipt is still written
                               without the approval counting, and the exit code is 1
  act approve --agent agent:<id> --action <name> [--amount .. --currency ..] [--args-file f|- [--args-sha256 h] | --args-sha256 h]
             --by person:<email> (--key <person.pem>|- | --sign-cmd <cmd> [--pub <public.pem>]) [--ttl 15m] [--mandate f] [--out f] [--for agent:<id>]
             [--reason "goodwill, ticket 4711"]   (0.31) Why, in one line. It is signed, and it stays in the receipt for good
             [--tool <name>] [--executor-key <public.pem|certificate.json|sha256>]   (0.24) only for this tool, only through this
                               gateway or agent folder; needed when the mandate has approval_binds
                               A person signs one call with their own key (stet person keygen). Valid up to --ttl (max 24h), use once
                               --sign-cmd (0.25, also for sign and mandate sign): a program with an absolute path that signs with a
                               YubiKey, an HSM or a cloud KMS. Bytes on stdin, base64 Ed25519 signature on stdout
  act request --requester agent:<id> --agent agent:<id> --action <name> (--args-file f|- [--canonical] | --args-sha256 h)
             --executor-key <public.pem|certificate.json> [--amount .. --currency ..] [--out f]
                               (0.15) The requester signs one call that another agent makes for it, with this folder's
                               receipt key. Valid 5 minutes, for one call
  act replay --mandate <new.json> [--against <old.json>] [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--args-dir <dir>]
                               (0.32) What would this mandate have said to the calls in the log? It changes nothing.
                               --args-dir: the saved arguments of the calls (one JSON file each), for rules about arguments.
                               Exit 0: each answer is the same. 1: some are different, or nobody can tell
  act stop [--reason ".."]     Kill switch: every stet act check denies until stet act resume. STET_STOP=1 does the same
  act resume                   Remove the stop

Gateway (see GATEWAY.md): the mandate check outside the agent, as an MCP proxy in front of the real server
  gateway (--upstream-cmd "<cmd args>" | --upstream-url <http(s) MCP endpoint>) --mandate <file> --cert <file|serial|agent id>
          [--approvals-dir d] [--key gateway.pem] [--listen stdio|http://127.0.0.1:PORT] [--observe] [--hide-unmapped]
          [--agent agent:<id>] [--registry r] [--offline] [--status-max-age s] [--cancel-grace 30] [--allow-self-declared] [--accept domain-confirmed]
          [--max-sessions 8] [--session-idle 1800]   (http: sessions at most, seconds without messages before one ends)
          [--listen-token <file>]        (0.24, http) clients must send Authorization: Bearer <the text in the file>
          [--peer-certs a.json,b.json]   (0.15) requesters' certificates for calls made on behalf of another agent
          [--nonce-dir d]                (0.15) a nonce store for signed requests, and since 0.24 for approvals, shared by gateways and replicas (or STET_NONCE_DIR)
                                         (params._meta "stet/on_behalf_of"); others are looked up in the registry
                               Forwards every message; each tools/call is checked (kill switch, mandate, signed approval)
                               and gets an act receipt signed with the gateway key (checked_by: gateway)
  gateway keygen --out <dir> [--alg ed25519|p256]   The gateway key (gateway.pem, gateway.pub.pem); name it with stet agent init --gateway-key

Deals between agents (see DEALS.md):
  deal offer --terms <terms.json> [--to <their cert.json>] [--role buyer] [--cert <cert.json>] [--out f]   Sign deal terms as this agent (DEALS.md)
                               --to (0.24): the offer names the agent it is for, and nobody else can accept it
             [--mandate <file>]   (0.24) The deal must be inside the mandate, as for stet act check: else nothing is signed
                               (exit 3), or a person must approve first (exit 4, with a draft and the command). Then:
             --draft <draft.json> --approval <a.json> [--approved-by person:<email>]   The name alone counts only when the
                               mandate lists no approvers
  deal accept <offer.json> [--certs their.json [--issuer <stet-issuer.json> | --online]] [--role seller] [--cert f] [--out f]
             [--mandate <file>] [--approval a.json]   Check another agent's offer and add this agent's signature. Exit codes as above
  deal cancel <deal.json> --reason "…" [--cert f] [--out f]       Ask to cancel. The deal stays; the record says who and why
  deal accept-cancel <deal.json> <cancel.json> [--cert f] [--out f]   Agree to the other party's cancel
  deal verify <deal.json|bundle.json> [records…] [--certs a.json,b.json] [--online] [--registry r] [--issuer <stet-issuer.json>]
             [--cancel-received <UTC time>]   (0.24) when you received the cancel: a cancel of one side inside its window
                               valid, cancelled, disputed or invalid, with reasons and with the points that were not checked.
                               Exit 1 unless valid or cancelled; --strict (0.24): exit 1 also when a point is not checked
  deal bundle <deal.json> [records…] --certs a.json,b.json [--out f]   One file for an insurer or a payment provider

Questions of buyers and auditors (see ANSWERS.md, since 0.26):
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

Trust pages (see PAGES.md). --to <https://…> or STET_PAGE_SITE names another page server than https://trust.vantar.xyz:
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

Certified agents (see AGENT-CERT.md):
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
             [--gateway-key <gateway.pub.pem>]   (0.13) the stet gateway's key: verify then knows which calls it checked
             [--key-storage file|secure-enclave|tpm|pkcs11|other]   (0.14) where the receipt key is kept; only with this flag
                               (verifiers before 0.14 reject it). proof: declared, shown as a claim only
                               Write .stet/agent/request.json, signed with the folder key (= the agent's receipt key)
  agent diff [<cert.json>] [--mandate <file>] [--enforce [minor]]  What changed since the certificate's build and the next step
                               --enforce: exit 3 on a material change (CI deploy gate); --enforce minor: also on a minor one
  agent build [--mandate <file>] [--out f]   Build fingerprint from agent.build in .stet/config.yml (pinned model, prompts, tools, MCP, code) → .stet/agent/build.json
  agent attest --tee sev-snp|tdx|nvidia-cc|tpm --evidence <report> [--certs <chain.pem>] [--nonce <nonce.json>]   Put platform
                               evidence into request.json, bound to the receipt key, the build and the issuer's nonce.
                               --binding [--nonce <nonce.json>] prints the report data to use
  agent attest-inference --provider org:<domain> --adapter generic/1|contrast/1 --evidence <doc> [--nonce <nonce.json>] [--build <build.json>]
                               (0.15) Put an inference provider's attestation document into request.json (attested
                               inference, INFERENCE.md); one entry per provider, at most 4. No network.
                               --fetch <https url> [--header "Name: value"]... instead of --evidence: POST the binding as
                               the nonce and read {"AttestationDoc"}; token from STET_INFERENCE_TOKEN (env only)
                               --binding --provider org:<domain> [--nonce <nonce.json>] prints the 32-byte nonce for the provider
  agent wba --pub <public.pem> [--domain d]   Web Bot Auth key directory (JWKS) and keyid; add --wba-key <public.pem> to agent init to bind it
  agent self-declare [--days N] [--hide f1,f2]   A self-declared certificate signed with your own key (free; never shows the Stet mark)
  agent present --reveal f1,f2 [--cert f] [--disclosures f] [--out f]   Show a site only the hidden fields it needs (AGENT-CERT.md, Hidden fields)
  agent verify <serial|agent-id|wba:<keyid>|domain|url|file> [--registry <url|dir>] [--receipts f.jsonl [--act <receipt-id|all>]] [--offline] [--strict]
             [--issuer f] [--revoked f] [--log f] [--evidence <dir>] [--evidence-keys a.json,b.json]
             [--for-cert a.json,b.json]   (0.15) certificates of requesters named in on_behalf_of (RECEIPTS.md)
             [--accept domain-confirmed]   exit 0 also for a self-declared certificate that its own domain names. valid stays false
                               Check a certificate. Exit 0 only for a valid Stet Certified agent.
                               wba:<keyid> (0.22): the Web Bot Auth keyid of a signed request; the certificate must name that key
  agent show <target>          Same check, longer human summary
  agent forget-registry --registry <url|dir>   (0.24) Forget what this machine saw at a registry (after a real reset of it; for a person)
  agent drill --agent agent:<id> [--mandate f] [--action <name>] [--by person:<you>] [--key <gateway.pem>]
                               (0.24) Test the kill switch: probe, set the stop, probe (must be denied), clear the stop, probe again.
                               The probe runs the stet act check decision only, never a tool. One signed receipt records the drill.
                               A stop that was active before stays. Exit 0 pass, 3 fail, 2 usage (GATEWAY.md, Kill-switch drill)
  agent drill --revocation --cert <file|serial|agent-id> --agent agent:<id> [--expect-revoked] [--registry <url|dir>] [--offline] [--status-max-age <s>]
                               Read-only: verify the signed revocation list for the certificate and record its age and next_update.
                               --expect-revoked: pass when the check denies a revoked (test) certificate. Never issues or revokes

Evidence from testers (see EVIDENCE.md):
  evidence keygen --out <dir> --domain <your domain> [--not-after YYYY-MM-DD]   A tester's signing key and the
                               stet-evidence-keys.json to serve at https://<domain>/.well-known/stet-evidence-keys.json
  evidence sign <report> --agent agent:<id> (--build-file <build.json> [--bind-code] | --build <material sha256> --prompts <sha256> [--manifest <sha256>])
             --kind redteam|guardrail|sandbox|monitoring|other
             --by org:<domain> --key <private.pem>|- [--expires YYYY-MM-DD] [--summary summary.json] [--report-uri https://…] [--out f]
                               A tester signs a statement about one agent build (default 90 days, at most one year)
  evidence verify <statement.json> [--cert <cert.json>] [--issuer f | --registry <url>] [--evidence-keys f] [--offline] [--allow-self-declared]
                               Check a statement. Exit 0 when it passes; without --cert the result is signature_only (exit 1): the build
                               and operator are not compared. A certificate that does not verify gives not_checked (exit 1, 0.24)
  evidence add <statement.json> [--evidence-keys f] [--offline]   The operator stores a statement in .stet/agent/evidence/;
                               the next stet agent init lists it in the certificate request

Issuer (Vantar Group LLC and licensed auditors; useless without a Stet key):
  issuer keygen --root|--issuing|--auditor|--status --out <dir>
  issuer delegate --root-key - --pub <pem> --role issuing|auditor|status --key-id <id> --valid-until <date> [--auditor auditor:<id>] --state <dir>
  issuer issue <request.json> --mandate <file>|--mandate-not-checked --level verified|audited --checks checks.yml --key - --state <dir> [--registry <url>] [--days 90]
                               (0.24) --mandate: the operator's mandate file. The summary must be what it says, and the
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
             [--record-nonce]   (0.14) also put hardware.nonce_sha256 in the certificate (needs verifiers 0.14 or later);
                               single use of a nonce is checked against the log either way
             [--inference-policy policy.json]   (0.15) Verify the request's inference attestations (stet-inference-policy:
                               providers, allowed deployments, platform policy) and add inference to the certificate
                               (needs verifiers 0.15 or later); fails when any entry does not verify or was used before
  issuer attest-nonce --key - --state <dir> [--out nonce.json]   A signed fresh nonce for an operator's attestation
                               (policy requires_nonce, max_age_days); the operator runs stet agent attest --nonce <file>
             [--agent agent:<id>] [--receipt-key <public.pem>]   (0.14) the nonce is valid only for this agent and/or
                               receipt key; issue refuses it for another (nonce_wrong_subject)
  issuer tester add <domain> --kinds redteam[,…] [--not-after YYYY-MM-DD] --root-key - --state <dir>   Accredit a tester
  issuer tester remove <domain> --root-key - --state <dir>
  issuer renew <old-serial> <request.json> --mandate <file>|--mandate-not-checked --reason build_change|scheduled --checks checks.yml --key - --state <dir> [--level ..]
                               New certificate that replaces the old one (minor build change: same expiry, needs behavior_retest)
                               (0.24) fields that the old one hides stay hidden (needs --disclosures-out); [--reveal f1,f2] shows them
                               (0.22) a certificate with a Web Bot Auth key needs a passing wba_key_possession check
  issuer revoke <serial> --reason key_compromise|mandate_breach|operator_request|non_payment|misstatement --key - --state <dir> [--next-update 24h]
                               [--rebuild-from-log]: only when the stored list has no valid signature and the log matches your own copy
  issuer refresh-status --key - --state <dir> [--next-update 24h]   Sign the revocation list again (new next_update).
                               [--rebuild-from-log] (0.24, an issuing key): after the key that signed the list was revoked as compromised
                               The key may be an issuing key or a status key (since 0.20: it can sign only this list)
                               [--vouch-lines 3:<hash>,7:<hash>] (0.24, an issuing key): log lines whose key has ended, that you compared
                               with your own copy; the command prints number and hash of each
                               [--head-file <file>] (0.24, a job): refuse a log older than the head in this file (outside the state);
                               stet issuer registry verify <dir> --head-file <file> writes it when the registry is good
                               Run it and publish the registry before next_update, else kill switches deny (status_stale)
  issuer revoke-key <key-id> --reason key_compromise|license_end|retired --root-key - --state <dir>
  issuer registry build --state <dir> --out <dir> [--url <registry url>]
  issuer registry verify <dir|url> [--left-out s1,s2]   --left-out: serials that the build named as left out
                                [--future-lines n1,n2]   --future-lines: log lines with a wrong, later date that you know of
  --key - reads the private key from stdin, so it never touches disk.
  In place of --root-key: --root-sign-cmd <cmd> --root-pub <pem> signs through a device (YubiKey, HSM, KMS).
    Stet sends the bytes on stdin and wants one base64 Ed25519 signature on stdout; it checks it against --root-pub.

Common: --root <dir> (default: cwd) · --json · --agent <id> (for receipts) · --no-receipt
        --mandate <id|uri|file> (or STET_MANDATE): the permission the agent acts under, recorded in receipts
        --term-state (or STET_TERM_STATE=1; auto in Rex; STET_TERM_STATE=0 turns it off): check and renew report
          working/done/blocked/error to the terminal with OSC 7501, on stderr, only when stdout and stderr are a terminal
Exit codes: 0 ok · 1 check found errors · 2 usage or input error · act check: 3 deny, 4 ask`;

type Flags = Record<string, string | boolean>;

/** Flags that may be given more than once (each value is kept, in order, in `multi`). */
const REPEATABLE = new Set(["header"]);
/** The values of repeatable flags, set by main (for example --header, stet agent attest-inference --fetch). */
let multiFlags: Record<string, string[]> = {};
/** What stet act record ignored on its command line (recordargs.ts), set by main. */
let recordNotes: string[] | undefined;

function parseArgs(argv: string[]): { cmd?: string; pos: string[]; flags: Flags; repeated: string[]; differ: string[]; multi: Record<string, string[]> } {
  const pos: string[] = [];
  const flags: Flags = {};
  const repeated: string[] = [];
  const differ: string[] = []; // of these: given with another value
  const multi: Record<string, string[]> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("--")) {
      // Split at the first "=" only: a value may contain "=" (review: --approval=a=b.json).
      const eq = a.indexOf("=");
      const [k, inline] = (eq < 0 ? [a.slice(2), undefined] : [a.slice(2, eq), a.slice(eq + 1)]) as [string, string | undefined];
      // A flag given twice is an error: a later copy must never override an earlier one (review G-001).
      const first = k in flags && !REPEATABLE.has(k) ? flags[k] : undefined;
      if (first !== undefined) repeated.push(k);
      if (inline !== undefined) flags[k] = inline;
      else if (argv[i + 1] !== undefined && !argv[i + 1]!.startsWith("--")) flags[k] = argv[++i]!;
      else flags[k] = true;
      // A switch: =true and =1 are on, =false and =0 are off. Any other value stays and is refused (flagValueProblem).
      if (NO_VALUE_FLAGS.has(k) && inline !== undefined) flags[k] = /^(true|1)$/.test(inline) ? true : /^(false|0)$/.test(inline) ? false : inline;
      if (first !== undefined) {
        if (flags[k] !== first) differ.push(k);
        flags[k] = first;
      }
      // A repeatable flag without a value keeps an empty entry, so the command refuses it instead of dropping it.
      if (REPEATABLE.has(k)) (multi[k] ??= []).push(typeof flags[k] === "string" ? (flags[k] as string) : "");
    } else pos.push(a);
  }
  for (const k of Object.keys(flags)) if (flags[k] === false) delete flags[k];
  return { cmd: pos.shift(), pos, flags, repeated, differ, multi };
}

const str = (f: Flags, k: string) => (typeof f[k] === "string" ? (f[k] as string) : undefined);
const num = (f: Flags, k: string) => (str(f, k) ? Number(str(f, k)) : undefined);
const list = (f: Flags, k: string) => (str(f, k) ? str(f, k)!.split(",").map((x) => resolve(x.trim())).filter(Boolean) : undefined);

function out(data: unknown, human: () => Shown | (Shown | undefined)[], flags: Flags) {
  if (flags.json === true || !process.stdout.isTTY) printJson(data);
  else print(human());
}

// OSC 7501 terminal state (opt-in, TTY only): set by the commands that report one.
let termState: TermStateReporter | undefined;

function fail(code: string, why: string | Shown | Error, flags: Flags, more: object = {}): never {
  const what = message(why);
  termState?.emit({ state: "error", msg: String(what) });
  const asJson = flags.json === true || !process.stdout.isTTY;
  if (asJson) printJson({ error: { code, message: what, ...more } });
  else warn(say`stet: ${what}`);
  process.exit(2);
}

function failCaught(e: unknown, flags: Flags): never {
  if (e instanceof StetError) fail(e.code, e, flags);
  return fail("ERROR", e as Error, flags);
}

/** The path with symlinks resolved, also when its last parts do not exist yet (on macOS /var is /private/var). */
function realPath(x: string): string {
  let cur = resolve(x);
  const rest: string[] = [];
  while (!existsSync(cur)) {
    rest.unshift(basename(cur));
    const up = dirname(cur);
    if (up === cur) break;
    cur = up;
  }
  return join(realpathSync(cur), ...rest);
}

/** True when `p` is `dir` or below it, after resolving symlinks. */
function isInside(p: string, dir: string): boolean {
  const a = realPath(p);
  const b = realPath(dir);
  return a === b || a.startsWith(b + sep);
}

/**
 * Where `stet receipts export` may write (--out). Refused: a symbolic link, a directory, the input file (--file), and
 * any place inside .stet/receipts, .stet/keys, .stet/agent or .stet/cache (of --root or of any other folder): a file
 * there would replace the signed log, a key or the agent's files, or join the log as a new day file. Elsewhere inside
 * a .stet folder only the format's own default files (`own`, directly in .stet) may be written, new or existing:
 * Stet reads many names there (config.yml, people.yml, STOP, approvals/, deals/, checkpoints/).
 * The default place is in the fact folder: no link on the way to it (safefs.ts).
 */
const AR_FILES = ["audit-records.jsonl", "audit-records.manifest.json"];
function exportTarget(root: string, target: string, flags: Flags, input: string | undefined, own: string[]): string {
  const refuse = (why: string): never => fail("BAD_ARGS", `--out ${target}: ${why}. Nothing written`, flags);
  if (!str(flags, "out")) refuseLinks(root, target);
  let st: ReturnType<typeof lstatSync> | undefined;
  try {
    st = lstatSync(target);
  } catch {}
  if (st?.isSymbolicLink()) refuse("is a symbolic link");
  if (st && !st.isFile()) refuse("is not a regular file");
  const real = realPath(target);
  for (const d of ["receipts", "keys", "agent", "cache"]) {
    if (isInside(target, join(stetDir(root), d)) || real.includes(`${sep}.stet${sep}${d}${sep}`)) refuse(`is inside .stet/${d}`);
  }
  // Stet gives a meaning to many names in .stet (STOP, people.yml, approvals/, deals/, …): only the export's own file there.
  const inStet = isInside(target, stetDir(root)) || real.includes(`${sep}.stet${sep}`);
  if (inStet && !(basename(dirname(real)) === ".stet" && own.includes(basename(real)))) refuse(`inside .stet only the default file of this format may be written (${own.join(", ")}, directly in .stet). Use a place outside .stet`);
  if (input !== undefined && real === realPath(input)) refuse("is the receipt file given with --file");
  return target;
}

/**
 * Write an export file so that a reader sees the old file or the whole new one, never a part: a temporary file in the
 * same directory (mode 0600, created new), then a rename. `fill` gets a function that appends text. When `fill` throws,
 * the temporary file is removed and the target is not touched. Without --out the place is in the fact folder: there no link is followed.
 */
function writeExport(root: string, target: string, flags: Flags, fill: (write: (text: string) => void) => void): void {
  const own = !str(flags, "out");
  if (own) makeDir(root, dirname(target));
  else mkdirSync(dirname(target), { recursive: true });
  const tmp = join(dirname(target), `.${basename(target)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  const fd = own ? openInside(root, tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600) : openSync(tmp, "wx", 0o600);
  let buf = "";
  try {
    fill((text) => {
      buf += text;
      if (buf.length > 1 << 20) {
        writeSync(fd, buf);
        buf = "";
      }
    });
    if (buf) writeSync(fd, buf);
    closeSync(fd);
    if (own) refuseLinks(root, target);
  } catch (e) {
    try {
      closeSync(fd);
    } catch {}
    try {
      unlinkSync(tmp);
    } catch {}
    throw e;
  }
  renameSync(tmp, target);
}

/**
 * Stops an agent that follows a hint it should pass on. Not a security border: whoever runs commands can also unset STET_AGENT.
 * `runs`: "" where --agent names the agent that the command is about, not the one that runs it.
 */
function personOnly(cmd: string, flags: Flags, runs = str(flags, "agent")): void {
  const env = process.env.STET_AGENT?.trim();
  const who = [runs, env].find((a) => a?.startsWith("agent:")) ?? (env?.startsWith("person:") ? undefined : env);
  if (who) fail("PERSON_ONLY", `${cmd} is a decision of a person, and this runs as ${who}: ask the person to run it (in a shell without STET_AGENT)`, flags);
}

/**
 * What a person signs, before the key asks for a password or a touch: the whole text, then each point that the signature
 * covers. Nothing is cut: what the person did not see they did not sign.
 */
function willSign(what: Shown, text: string | undefined, points: Record<string, unknown>, warnings: string[] = []): void {
  const lines = Object.entries(points).filter(([, v]) => v !== undefined);
  tellPerson(joined([...(text === undefined ? [] : [block(text)]), say`You sign ${what}${text === undefined ? "" : say` (${text.trimEnd().split("\n").length} lines, above)`}:`, ...lines.map(([k, v]) => say`  ${ours(k)}: ${whole(v)}`), ...warnings.map((w) => say`  warning: ${w}`)], "\n"));
}
/** The points of a fact that a signature covers. `public` is not one of them: somebody can still set it later. */
const factPoints = (file: string, fm: Record<string, unknown>, c: { risk?: string; source?: string; subject?: string; value?: string; public?: boolean }, days: number) => ({
  file, "high risk": c.risk === "high" ? "yes" : "no", source: c.source ?? "none", subject: c.subject, value: c.value, title: factMeta(fm)?.title, jsonld: factMeta(fm)?.jsonld && JSON.stringify(factMeta(fm)!.jsonld), "on the web page": c.public === true ? "yes, stet publish shows it to everyone" : undefined, valid: `${days} days`,
});

/**
 * The key of a person (since 0.25): --key <file> or -, or --sign-cmd <command> that signs with a key it does not give
 * away. The command signs for a key that is listed for the person: `listed`, or --pub where no list is at hand.
 */
async function personSigner(flags: Flags, by: string, listed: string[] | undefined, required?: string): Promise<SigningKey | undefined> {
  const cmd = str(flags, "sign-cmd");
  if (cmd !== undefined && flags.key !== undefined) fail("BAD_ARGS", "use --key or --sign-cmd, not both", flags);
  if (cmd === undefined) {
    const k = str(flags, "key");
    if (k === undefined) return required === undefined ? undefined : fail("BAD_ARGS", required, flags);
    return loadPrivateKey(k === "-" ? "-" : resolve(k));
  }
  const pubFile = str(flags, "pub");
  const own = pubFile === undefined ? undefined : publicPem(readFileSync(resolve(pubFile), "utf8"));
  if (own !== undefined && listed && !listed.some((k) => samePublicKey(k, own))) fail("BAD_KEY", `--pub is not a key listed for ${by}`, flags);
  const pub = own ?? (listed?.length === 1 ? listed[0] : undefined);
  if (pub === undefined) fail("BAD_ARGS", listed === undefined ? "--sign-cmd needs --pub <the person's public.pem>: which key the command signs with" : listed.length ? `more than one key is listed for ${by}: say which one with --pub <public.pem>` : `no key is listed for ${by}`, flags);
  const { commandSigner } = await import("./signcmd");
  return commandSigner(cmd!, pub!, { person: true });
}

/** Payee lists (since 0.32, payeelist.ts). A person signs each list; only a block needs no signature, because it can only stop a payment. */
async function payeeCommand(root: string, pos: string[], flags: Flags) {
  const P = await import("./payeelist");
  const sub = pos[0];
  const usage = 'usage: stet payee show | add "<payee>" | remove "<payee>" | sign | block "<payee>"  --list <name>';
  if (!["show", "add", "remove", "sign", "block"].includes(sub ?? "")) fail("BAD_ARGS", usage, flags);
  for (const k of ["list", "from", "until", "note", "expires", "by", "key", "sign-cmd", "pub"]) if (flags[k] === true || flags[k] === "") fail("BAD_ARGS", `--${k} needs a value`, flags);
  const of: Record<string, string[]> = { from: ["add", "remove", "block"], until: ["add"], note: ["add", "block"], expires: ["add", "remove", "sign"], "accept-unsigned": ["add", "remove", "sign"] };
  for (const [k, subs] of Object.entries(of)) if (flags[k] !== undefined && !subs.includes(sub!)) fail("BAD_ARGS", `--${k} is only for these: ${subs.join(", ")}`, flags);
  const given = str(flags, "list");
  if (sub === "show") {
    if (pos.length > 1) fail("BAD_ARGS", usage, flags);
    const names = given ? [given] : P.payeeListNames(root);
    // An agent that asks gets no notes: they are words of people about a payee.
    const agent = process.env.STET_AGENT?.trim().startsWith("agent:") === true;
    const on = today();
    const lists = names.map((name) => {
      const use = P.loadPayeeList(root, name);
      let files: ReturnType<typeof P.readPayeeFiles> | undefined;
      let why: string | undefined;
      try {
        files = P.readPayeeFiles(root, name);
      } catch (e) {
        if (!agent) why = (e as Error).message; // it can have a piece of the file, and so a note
      }
      const plain = <T extends { note?: string }>(x: T): T => (agent && x.note !== undefined ? { ...x, note: undefined } : x);
      return { list: name, ok: !("problem" in use), ...("problem" in use ? { problem: why ?? use.problem } : { sha256: use.sha256 }), number: files?.list?.seq, expires: files?.list?.expires, entries: (files?.list?.entries ?? []).map((e) => ({ ...plain(e), ...(e.until !== undefined && e.until < on ? { over: true } : {}) })), blocks_without_signature: (files?.blocks ?? []).map(plain), ...(files?.lost.length ? { taken_out_of_the_file: files.lost.length } : {}), ...(files?.signed ? { last_signed: files.newest!.seq } : {}) };
    });
    if (lists.some((l) => !l.ok)) process.exitCode = 1;
    return out({ lists }, () => (lists.length ? lists.flatMap((l) => [
      l.ok ? say`✓ ${l.list}: signed, number ${l.number}, ends on ${l.expires}` : say`✗ ${"problem" in l ? l.problem : ""}`,
      ...l.entries.map((e) => say`    ${e.state === "allow" ? (e.over ? "over   " : "allow  ") : e.over ? "over   " : "BLOCKED"}  ${e.value}${e.until ? say`  until ${e.until}` : ""}${e.note ? say`  (${e.note})` : ""}`),
      ...l.blocks_without_signature.map((b) => say`    BLOCKED  ${b.value}  since ${b.at}, not in the signed list yet${b.note ? say`  (${b.note})` : ""}`),
      ...("taken_out_of_the_file" in l ? [say`    Somebody took ${l.taken_out_of_the_file} of these blocks out of the file. They still count on this computer`] : []),
      ...("last_signed" in l ? [say`    This computer kept the last signed list, number ${l.last_signed}. The next signature starts from it: stet payee sign. To use the entries above instead: --accept-unsigned`] : []),
    ]) : [say`No payee list in ${P.listsDir(root)}. A person makes the first one: stet payee add "<payee>" --list suppliers --expires <day> --by person:<email> --key <private.pem>`]), flags);
  }
  const name = given ?? fail("BAD_ARGS", "--list <name> is required, for example --list suppliers", flags);
  if (!P.LIST_NAME.test(name!)) fail("BAD_ARGS", "the name of a payee list is small letters, digits, - and _ (at most 64)", flags);
  // DE89 3704 0044 without quotes is three words: a block of the three would not stop the payee.
  if (pos.length > 2) fail("BAD_ARGS", "give one payee, with quotes around it when it has spaces. For more than one: --from <file>, one payee on each line", flags);
  const from = str(flags, "from");
  const one = pos[1];
  if (sub === "sign" ? one !== undefined : (one === undefined) === (from === undefined)) fail("BAD_ARGS", sub === "sign" ? "stet payee sign takes no payee: use stet payee add" : 'give one payee ("<payee>") or --from <file>, not both', flags);
  const values = from !== undefined ? readFileSync(resolve(from), "utf8").replace(/^\uFEFF/, "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean) : one !== undefined ? [one.trim()] : [];
  if (sub !== "sign" && !values.length) fail("BAD_ARGS", "there is no payee in it", flags);
  const note = str(flags, "note");
  if (sub === "block") {
    const r = P.blockPayees(root, name!, values, note);
    return out({ ok: true, file: r.file, blocked: r.blocked, already: r.already }, () => [say`Blocked now: ${r.blocked + r.already} of ${values.length}${r.already ? say` (${r.already} before)` : ""}. No rule with the list ${name} lets a payment to ${values.length === 1 ? "this payee" : "these payees"} pass.`, say`  A person takes a block off with stet payee remove.`], flags);
  }
  personOnly(sub === "add" ? "stet payee add" : sub === "remove" ? "stet payee remove" : "stet payee sign", flags, "");
  const by = str(flags, "by") ?? fail("BAD_ARGS", "--by person:<email> is required", flags);
  const until = str(flags, "until");
  const plan = P.planPayeeList(root, name!, {
    add: sub === "add" ? values.map((value) => ({ value, state: "allow" as const, ...(until !== undefined ? { until } : {}), ...(note !== undefined ? { note } : {}) })) : [],
    remove: sub === "remove" ? values : [],
    expires: str(flags, "expires"),
    folder: flags["accept-unsigned"] === true,
  });
  if (sub === "remove" && plan.missing.length) fail("NOT_FOUND", `not in the list ${name}: ${plan.missing.join(", ")}${plan.restored ? ". The list in the folder is not the last signed one, and a signature starts from the last signed one: stet payee sign brings it back" : ""}`, flags);
  if (plan.unsigned !== undefined && flags["accept-unsigned"] !== true) fail("LIST_UNSIGNED", `the list ${name} does not count as it is: ${plan.unsigned}. Anybody who can write this folder can have put a payee in it. Look at every entry (${command(`stet payee show --list ${shellWord(name!, "name")}`).exact()}), then run the command again with --accept-unsigned. Nothing was signed`, flags);
  const some = (xs: string[]) => (xs.length ? xs.join(" | ") : undefined);
  willSign(say`this payee list as ${by}`, JSON.stringify(plan.list, null, 2), { "may be paid now": some(plan.added), "not in the list any more": some(plan.removed), "NOT BLOCKED ANY MORE": some(plan.unblocked), "blocked, now with your signature": some(plan.blocked), ends: plan.list.expires, number: plan.list.seq }, [
    ...(plan.unsigned ? [`the list that was there did not count: ${plan.unsigned}. You sign each entry above`] : []),
    ...(plan.restored ? [`the list in the folder is not the one that a person signed last: ${plan.restored}. This one starts from the last signed list, which this computer kept. Ask who changed the files. To use the list in the folder instead: --accept-unsigned`] : []),
    ...(plan.theirs.length ? [`only the list in the folder blocks these, and now this list does too: ${plan.theirs.join(" | ")}`] : []),
    ...(plan.lost.length ? [`somebody took these blocks out of the file, ask who it was: ${plan.lost.join(" | ")}`] : []),
  ]);
  const key = loadPeople(root)?.get(by!.toLowerCase());
  const r = P.signPayeeList(root, plan, by!, (await personSigner(flags, by!, key === undefined ? [] : [key], "--key <private.pem> (or - for stdin), or --sign-cmd <command>, is required: a person signs each payee list"))!);
  return out({ ok: true, file: r.file, list_sha256: r.sha256, number: plan.list.seq, expires: plan.list.expires, added: plan.added.length, removed: plan.removed.length, unblocked: plan.unblocked.length, ...(plan.restored ? { restored: plan.restored } : {}) }, () => say`Signed the payee list ${name}, number ${plan.list.seq}: ${plan.list.entries.filter((e) => e.state === "allow").length} may be paid, ${plan.list.entries.filter((e) => e.state === "block").length} blocked. It ends on ${plan.list.expires}`, flags);
}

/** The mandates that Stet knows here and that name this person: they are files of their own, and a certificate has their hash. */
function mandatesOf(root: string, flags: Flags, id: string): { file: string; signed_by: boolean; approver: boolean; only_approver: boolean }[] {
  const files = [...new Set([str(flags, "mandate"), process.env.STET_MANDATE, join(root, ".stet", "agent", "mandate.json")].filter((x) => x !== undefined && x !== "").map((x) => resolve(x!)))];
  return files.flatMap((file) => {
    if (!existsSync(file)) return [];
    try {
      const m = JSON.parse(readFileSync(file, "utf8"));
      const ids: string[] = (Array.isArray(m?.approvers) ? m.approvers : []).map((a: { id?: unknown }) => String(a?.id).toLowerCase());
      const x = { file, signed_by: String(m?.signed_by).toLowerCase() === id, approver: ids.includes(id), only_approver: ids.includes(id) && ids.every((i) => i === id) };
      return x.signed_by || x.approver ? [x] : [];
    } catch {
      return [];
    }
  });
}

function fileArg(root: string, pos: string[], flags: Flags): string {
  const rel = pos[0];
  if (!rel) fail("BAD_ARGS", "missing <file>", flags);
  const abs = factPath(root, rel!);
  if (!abs) fail("NOT_FOUND", `no such fact file: ${rel} (only .md files inside the folder, not in .stet or other dot-folders)`, flags);
  return abs!;
}

// GitHub Actions: one annotation per finding, plus a Markdown table in the job summary.
function githubReport(root: string, findings: Finding[], s: ReturnType<typeof stats>, errors: number): string {
  const esc = (v: string) => v.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
  const escProp = (v: string) => esc(v).replace(/:/g, "%3A").replace(/,/g, "%2C");
  const cmd = { error: "error", warn: "warning", info: "notice" } as const;
  const lines = findings.map((f) => {
    const file = relative(process.cwd(), join(root, f.file)).split(sep).join("/");
    const at = f.file === "." ? "" : `file=${escProp(file)},`;
    return `::${cmd[f.level]} ${at}title=${escProp(`stet ${f.code}`)}::${esc(`${f.message}\nFix: ${f.fix}`)}`;
  });
  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary) {
    const page = [
      `## Stet check: ${errors ? `✗ ${errors} errors` : "✓ no errors"}`,
      "",
      `${s.files} facts · ${s.certified} certified · ${s.valid} valid · ${s.uncertified} uncertified`,
      "",
      ...(findings.length ? ["| Level | Code | File | Message |", "|---|---|---|---|", ...findings.map((f) => `| ${f.level} | ${f.code} | ${mdCode(f.file)} | ${md(f.message)} |`)] : []),
      "",
    ].join("\n");
    appendFileSync(summary, page);
  }
  lines.push(`${s.files} facts · ${s.valid} valid · ${errors ? `${errors} errors` : "no errors"}`);
  return lines.join("\n");
}

/** Write a command's result. --out is the person's own path; the default path is in the fact folder, where a link is refused. */
function writeResult(root: string, file: string, data: string | Uint8Array, flags: Flags) {
  if (!str(flags, "out")) return writeInside(root, file, data);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, data);
}

/** The lines of the folder's own log, and what is wrong with them against the head kept outside the folder. One read. */
function ownLog(root: string) {
  let lines: string[] = [];
  const p = checkHead(root, () => (lines = readReceiptLines(root))).problem;
  return { lines, problems: p ? [p] : [] };
}

/** Witness entries saved by `receipts anchor` (.stet/witness/<witness key sha256>.jsonl). */
function saveWitnessEntry(root: string, e: import("./witness").WitnessEntry) {
  appendInside(root, join(stetDir(root), "witness", `${e.witness_key_sha256}.jsonl`), JSON.stringify(e) + "\n");
}

function savedWitnessEntries(root: string, witnessPublicPem: string): import("./witness").WitnessEntry[] {
  let fp: string;
  try {
    fp = keyFingerprint(witnessPublicPem);
  } catch {
    return [];
  }
  const f = join(stetDir(root), "witness", `${fp}.jsonl`);
  if (!existsSync(f)) return [];
  const out: import("./witness").WitnessEntry[] = [];
  for (const l of readFileSync(f, "utf8").split("\n").filter(Boolean)) {
    try {
      out.push(JSON.parse(l));
    } catch {
      // a torn local copy: skip the line
    }
  }
  return out;
}

/** stet check --watch: re-run the check, print only changes, keep the terminal state live, exit 0 once all facts are valid. */
async function watchCheck(root: string, flags: Flags, ts: TermStateReporter): Promise<void> {
  if (flags.json === true || !process.stdout.isTTY) fail("BAD_ARGS", "--watch needs a terminal: it does not work with --json or piped output", flags);
  const interval = str(flags, "interval") === undefined ? 2 : Number(str(flags, "interval"));
  if (!Number.isFinite(interval) || interval < 0.1 || interval > 3600) fail("BAD_ARGS", "--interval must be seconds between 0.1 and 3600", flags);
  const time = () => new Date().toTimeString().slice(0, 8);
  await watchUntilValid(root, {
    intervalMs: interval * 1000,
    onRound: (r, changed) => {
      if (!changed) return;
      ts.emit(r.state);
      const lines = r.ok ? [say`✓ all facts valid`] : r.errors;
      print([say`${ours(time())}  ${r.state.msg ?? r.state.state}`, ...lines.map((l) => say`          ${l}`)]);
    },
  });
  process.exitCode = 0;
}

/** Stop every folder the command line may mean, then say what was wrong with its spelling (exit 2). */
async function stopCommand(q: import("./stopargs").StopRequest) {
  const K = await import("./killswitch");
  const flags: Flags = q.json ? { json: true } : {};
  if (q.helpOnly) {
    warn(say`stet: Nothing was stopped: this prints the help. To stop: stet act stop`);
    return print(paste(HELP));
  }
  const given = [...new Set(q.roots.map((r) => resolve(r)))];
  const there = given.filter((r) => existsSync(r));
  // A misspelled --root may not be the folder that was meant: the current folder stops too.
  if (!q.roots.length || q.problems.some((p) => p.includes("did you mean --root?"))) there.push(process.cwd());
  if (!there.length) fail("NOT_FOUND", `root does not exist: ${given.join(", ")}. Nothing was stopped.`, flags);
  for (const r of given) if (!existsSync(r)) q.problems.push(`root does not exist: ${r}`);
  let failed: unknown;
  const done: { root: string; r: ReturnType<typeof K.stopAgent> }[] = [];
  for (const root of new Set(there)) {
    try {
      done.push({ root, r: K.stopAgent(root, q.reason) });
    } catch (e) {
      failed ??= e; // the other folders still stop
    }
  }
  if (done.length) {
    const r = done[0]!.r;
    const notes: (string | Shown)[] = r.not_recorded ? [`The agent is stopped, but this time and reason are not in the STOP file (${r.not_recorded}): write them down elsewhere.`] : [];
    if (r.reason_cut) notes.push(`The reason has ${r.reason_cut} characters: the STOP file has the first 1000.`);
    if (r.held_by_link) notes.push(say`${r.held_by_link} is a symbolic link. It stops the agent as long as it is there. This stop is next to it and holds also after that. Look at who made the link, put the real folder in its place, then run ${K.stopCommand(done[0]!.root)}.`);
    if (r.kept_file) notes.push(`The STOP file that was there is damaged, unreadable or too large: it is kept as ${r.kept_file}`);
    if (r.not_kept) notes.push(`The STOP file that was there is damaged, unreadable or too large, and it could not be kept: its text is lost.`);
    const also = done.slice(1).map((d) => d.r.file);
    if (also.length) notes.push(`Also stopped: ${also.join(", ")}`);
    if (failed === undefined) out({ ok: true, stopped: true, ...r, ...(also.length ? { also_stopped: also } : {}) }, () => [r.already_stopped ? say`Already stopped since ${r.stopped_at}: the first time and reason are kept${r.not_recorded ? "" : say`, this one is added`}. Undo with ${K.stopCommand(done[0]!.root)} (${r.file})` : say`Stopped: every stet act check now denies. Undo with ${K.stopCommand(done[0]!.root)} (${r.file})`, ...notes.map((x) => message(x))], flags);
  }
  if (failed !== undefined) {
    for (const d of done) warn(say`stet: stopped ${d.root}, but another folder is not stopped:`);
    return failCaught(failed, flags);
  }
  if (q.problems.length) {
    warn(say`stet: The agent is stopped in ${done.map((d) => d.root).join(", ")}. The command has a mistake: ${q.problems.join("; ")}`);
    process.exitCode = 2;
  }
}

async function main() {
  // A person's stop comes before every other look at the command line (stopargs.ts).
  const stopArgs = stopRequest(process.argv.slice(2));
  if (stopArgs) return await stopCommand(stopArgs).catch((e) => failCaught(e, { json: stopArgs.json }));
  const { cmd, pos, flags, repeated, differ, multi } = parseArgs(process.argv.slice(2));
  multiFlags = multi;
  if (missedStop(cmd, pos[0], process.argv.slice(2))) fail("NOT_STOPPED", 'NOT stopped: this is not the stop command. To stop the agent: stet act stop [--root <dir>] [--reason "..."]', flags);
  // stet act record: the call ran, so one odd flag does not cost its receipt (recordargs.ts).
  if (cmd === "act" && pos[0] === "record") {
    if (differ.includes("root")) fail("BAD_ARGS", "NO RECEIPT: --root is given twice with different values, so the folder of the log is not known. Run it again with the right one", flags);
    recordNotes = (await import("./recordargs")).tidyRecordFlags(flags, differ);
    if (recordNotes) {
      repeated.length = 0;
      if (pos.includes("")) recordNotes.push("an argument is empty");
      pos.splice(0, pos.length, ...pos.filter(Boolean));
    }
  }
  if (repeated.length) fail("BAD_ARGS", `flag given twice: --${repeated.join(", --")}`, flags);
  // --help and --version count only alone (after at most a command and its subcommand). Between other arguments
  // they are a mistake: exit 2, so `stet act check ... --currency --help` is never read as an allow (since 0.24).
  const first = process.argv[2];
  const decision = DECISION_COMMANDS.find((c) => c === cmd || c === `${cmd} ${pos[0]}`);
  const alone = pos.length <= 1 && Object.keys(flags).length === 1 && !decision;
  if (cmd === "version" || first === "--version" || (flags.version === true && alone)) return print(ours(VERSION));
  if (!cmd || cmd === "help" || first === "--help" || (flags.help === true && alone)) return print(paste(HELP));
  if (flags.help !== undefined || flags.version !== undefined) {
    warn(paste(HELP));
    warn(say`\nstet: nothing was done. ${decision ? `The exit code of stet ${decision} is a decision, so --help and --version are exit 2 here: use stet --help` : "--help and --version work only alone, for example stet act --help"}`);
    process.exit(2);
  }
  if (decision) {
    // An empty variable in a script must not turn into a check of something else (this folder, the pinned key).
    const bad = [...(pos.includes("") ? ["an argument is empty"] : []), ...flagValueProblems(flags)];
    if (bad.length) fail("BAD_ARGS", `${bad.join(", ")}: nothing was checked. Is a variable of your script not set?`, flags);
    const unused = cmd === "check" ? pos[0] : decision === "receipts verify" && flags.format === undefined ? pos[1] : undefined;
    if (unused !== undefined) warn(say`stet: warning: ${JSON.stringify(unused.slice(0, 200))} is not used: this checks the folder ${resolve(str(flags, "root") ?? ".")}. Another folder: --root <dir>${cmd === "check" ? "" : ", a log file: --file <x.jsonl>"}`);
  }
  const unknown = Object.keys(flags).filter((k) => !KNOWN_FLAGS.has(k));
  if (unknown.length) fail("BAD_ARGS", `unknown flag: --${unknown.join(", --")}${unknown.map((k) => suggestFlag(k)).filter(Boolean).map((x) => ` (did you mean --${x}?)`).join("")}`, flags);
  // --since and --after belong to one command only: anywhere else they would be ignored without a word.
  for (const k of ["since", "after"]) {
    if (flags[k] !== undefined && !(cmd === "receipts" && pos[0] === "export" && flags.format === "ocsf")) fail("BAD_ARGS", `--${k} is only for stet receipts export --format ocsf`, flags);
  }
  const root = resolve(str(flags, "root") ?? process.cwd());
  if (!existsSync(root)) fail("NOT_FOUND", `root does not exist: ${root}`, flags);
  const agent = str(flags, "agent") ?? process.env.STET_AGENT ?? "unknown";
  const receipts = flags["no-receipt"] !== true;
  if (str(flags, "mandate")) process.env.STET_MANDATE = str(flags, "mandate");
  const mode = (str(flags, "mode") ?? "verified") as Mode;
  if (mode !== "verified" && mode !== "annotate") fail("BAD_ARGS", "--mode must be verified or annotate", flags);

  try {
    switch (cmd) {
      case "init": {
        const cfg = writeDefaultConfig(root);
        const rulesPath = join(stetDir(root), "AGENT_RULES.md");
        writeInside(root, rulesPath, AGENT_RULES);
        const agentsFile = str(flags, "agents-file");
        if (agentsFile) {
          const p = resolve(agentsFile);
          writeFileSync(p, withRules(existsSync(p) ? readFileSync(p, "utf8") : ""));
        }
        const keys = ensureKeys(root); // last: when it refuses, stet pin is all that is left to do
        return out({ ok: true, config: cfg, public_key: keys.pub, agent_rules: rulesPath, agents_file: agentsFile ? resolve(agentsFile) : undefined }, () => say`Initialized Stet in ${root}\n  config: ${cfg}\n  public key: ${keys.pub} (commit it; private.pem is gitignored)\n  agent rules: ${rulesPath}${agentsFile ? say`\n  added the rules to ${resolve(agentsFile)}` : say`\n  add them to your AGENTS.md or CLAUDE.md: stet init --agents-file AGENTS.md`}`, flags);
      }
      case "check": {
        termState = processReporter({ flag: flags["term-state"] === true, json: flags.json === true });
        if (flags.watch === true) return await watchCheck(root, flags, termState);
        termState.emit({ state: "working", msg: "checking facts" });
        const cfg = loadConfig(root);
        const files = scan(root);
        const findings = check(files, { strict: flags.strict === true, expiringDays: cfg.expiring_days, people: loadPeople(root) !== null, unpinned: pinWarning(root) });
        termState.emit(checkState(files, findings));
        const s = stats(files, findings);
        const errors = findings.filter((f) => f.level === "error").length;
        const shown = flags.all === true || flags.strict === true ? findings : findings.filter((f) => f.level !== "info");
        if (str(flags, "format") === "github") {
          print(raw(githubReport(root, shown, s, errors)));
          process.exitCode = errors ? 1 : 0;
          return;
        }
        out({ root, on: today(), ok: errors === 0, stats: s, findings: flags.stats === true ? undefined : shown }, () => {
          const lines: (Shown | undefined)[] = flags.stats === true ? [] : shown.map((f) => say`${pad(ours(f.level), 5)} ${pad(ours(f.code), 26)} ${f.file}\n      ${message(f.message, f)}`);
          const codes = joined(Object.entries(s.by_code).map(([k, v]) => say`${ours(k)}=${v}`), "  ", "none");
          lines.push(
            say`\n${s.files} facts · ${s.certified} certified · ${s.valid} valid · ${s.uncertified} uncertified (median age ${s.uncertified_age_days.median ?? "-"} days, ${s.uncertified_age_days.over_90} older than 90 days)`,
            s.stale_marked_but_served ? say`${s.stale_marked_but_served} facts say SUPERSEDED/OUTDATED/DEPRECATED in their text but nothing stops an agent from reading them` : undefined,
            say`findings: ${codes}`,
            errors ? say`✗ ${errors} errors` : say`✓ no errors`,
          );
          return lines;
        }, flags);
        process.exitCode = errors ? 1 : 0;
        return;
      }
      case "brief": {
        // Never fail a session start: no .stet folder means nothing to say.
        if (!existsSync(stetDir(root))) return;
        try {
          print(raw(brief(root)));
        } catch {}
        return;
      }
      case "report": {
        if (flags.audit === true) return auditReportCommand(root, flags);
        if (flags.framework !== undefined) fail("BAD_ARGS", "--framework works only with report --audit", flags);
        for (const k of [...REPORT_ONLY, "questions", "rule", "require", "answers"]) if (flags[k] !== undefined) fail("BAD_ARGS", `--${k} works only with report --audit`, flags);
        const r = buildReport(root);
        const html = str(flags, "html");
        if (html) {
          writeFileSync(resolve(html), renderHtml(r));
          out({ ok: r.ok, html: resolve(html) }, () => say`Wrote ${resolve(html)}`, flags);
        } else if (str(flags, "format") === "markdown") print(raw(renderMarkdown(r).trimEnd()));
        else out(r, () => renderText(r, !process.env.NO_COLOR), flags);
        process.exitCode = r.ok ? 0 : 1;
        return;
      }
      case "sources": {
        const results = await checkSources(root, scan(root), { local: flags["local-sources"] === true });
        const bad = results.filter(drifted);
        out({ ok: bad.length === 0, results }, () => joined(results.map((r) => say`${pad(ours(r.status), 14)} ${r.file}${r.detail ? say`  (${r.detail})` : ""}`), "\n", "No facts with a certificate."), flags);
        process.exitCode = bad.length ? 1 : 0;
        return;
      }
      case "renew": {
        termState = processReporter({ flag: flags["term-state"] === true, json: flags.json === true });
        termState.emit({ state: "working", msg: "building the renew queue" });
        const cfg = loadConfig(root);
        const files = scan(root);
        const all = renewQueue(files, { expiringDays: cfg.expiring_days, includeUncertified: flags["skip-uncertified"] !== true });
        let tasks = all.slice(0, num(flags, "max") ?? 20);
        let notRead: string[] = [];
        if (flags.sources === true) {
          const byPath = new Map(files.map((f) => [f.path, f]));
          const checked = await checkSources(root, files, { local: flags["local-sources"] === true });
          const changed = checked.filter(drifted);
          notRead = checked.filter((r) => r.status === "not_read").map((r) => r.file);
          const first = changed.map((r) => sourceTask(byPath.get(r.file)!, r));
          tasks = [...first, ...tasks.filter((t) => !changed.some((c) => c.file === t.file))].slice(0, num(flags, "max") ?? 20);
        }
        termState.emit(renewState(tasks));
        const remaining = Math.max(0, all.length - tasks.length);
        return out({ on: today(), total: all.length, remaining, tasks, ...(notRead.length ? { sources_not_read: notRead } : {}) }, () => [joined(tasks.map((t) => say`[${ours(t.risk)}] ${pad(t.why, 11)} ${t.file}\n  → ${message(t.next, t)}`), "\n", "Nothing to renew."), remaining ? say`\n${remaining} more tasks (${all.length} in total): run stet renew again after these, or --max <n>` : undefined, notRead.length ? say`\n${notRead.length} sources are outside the folder or not public and were not read (${joined(notRead.slice(0, 5))}${notRead.length > 5 ? ", …" : ""}): add --local-sources` : undefined], flags);
      }
      case "attest": {
        const abs = fileArg(root, pos, flags);
        const by = str(flags, "by");
        const result = str(flags, "result") as AttestResult | undefined;
        if (!by) fail("BAD_ARGS", "--by agent:<id> is required", flags);
        if (!result || !["confirmed", "changed", "refuted"].includes(result)) fail("BAD_ARGS", "--result must be confirmed, changed or refuted", flags);
        const risk = str(flags, "risk") as "low" | "high" | undefined;
        if (risk && risk !== "low" && risk !== "high") fail("BAD_ARGS", "--risk must be low or high", flags);
        const seen = factText(root, abs); // before the source is loaded
        const old = readFact(root, abs).cert;
        const { note, warning, ...fp } = result === "refuted" ? { note: undefined, warning: undefined } : await sourceFingerprint(root, str(flags, "source") ?? old?.source, str(flags, "quote"), old);
        const keyed = flags.key !== undefined || flags["sign-cmd"] !== undefined;
        if (keyed) {
          personOnly("stet attest with the key of a person", flags, "");
          const { fact, text } = readFactText(root, abs);
          if (text !== seen) fail("CHANGED", "the file changed while it was checked: look at the new text, then try again", flags);
          const c = { ...old, risk: attestRisk(root, fact.path, askedPath(root, pos[0]!), risk, wasHighRisk(fact.frontmatter.stet, fact.cert)), source: str(flags, "source") ?? old?.source, subject: str(flags, "subject") ?? old?.subject, value: str(flags, "value") ?? old?.value };
          const ttl = loadConfig(root).ttl_days;
          willSign(say`this fact as ${by}, ${result}`, seen, factPoints(fact.path, fact.frontmatter, c, c.risk === "high" ? ttl.high : ttl.low));
        }
        const own = loadPeople(root)?.get(by!.toLowerCase());
        const key = keyed ? await personSigner(flags, by!, own === undefined ? [] : [own]) : undefined;
        const cert = attest(root, abs, { by: by!, result: result!, evidence: str(flags, "evidence") ?? "", source: str(flags, "source"), risk, owner: str(flags, "owner"), subject: str(flags, "subject"), value: str(flags, "value"), key, asked: askedPath(root, pos[0]!), seen, ...fp });
        const f = readFact(root, abs);
        if (warning) warn(say`stet: warning: ${warning}`);
        if (receipts) writeReceipt(root, { kind: "attest", agent: by!, tool: "attest", facts: [factRef(f)] });
        return out({ ok: true, file: f.path, certificate: cert, ...(note ? { note } : {}), ...(warning ? { warnings: [warning] } : {}) }, () => say`${note ? say`note: ${note}\n` : ""}${f.path}: ${cert.status}${cert.status === "pending_sign" ? say` (high risk: ${cert.owner ?? "a person"} must run stet sign)` : ""}, expires ${cert.expires ?? "-"}`, flags);
      }
      case "sign": {
        const abs = fileArg(root, pos, flags);
        const by = str(flags, "by");
        personOnly("stet sign", flags, "");
        if (!by) fail("BAD_ARGS", "--by person:<email> is required", flags);
        // Without people.yml a person signature is only a typed name (outside review 12.2026): refuse unless asked for.
        if (loadPeople(root) === null && flags.unkeyed !== true)
          fail("NEEDS_PEOPLE", say`this folder has no .stet/people.yml, so anyone could sign as ${by}. List who may sign first: ${command(`stet person add ${shellWord(by!, "person")} --pub <their public.pem>`)} (see README, Who may sign). To sign without a key anyway: ${command(`stet sign <file> --by ${shellWord(by!, "person")} --unkeyed`)} (put --unkeyed last); stet check then warns UNKEYED_SIGN.`, flags);
        // Before the signature: what the person signs besides the text, and whether it is still what the agent checked.
        const { fact: now, text: seen } = readFactText(root, abs);
        const text = factMeta(now.frontmatter);
        const was = now.cert?.meta_sha256;
        const warnings = now.cert && was !== metaHash(text) ? [was ? "title or jsonld was changed after the last check: compare them with the source" : "the last check does not cover title or jsonld (they are new, or it was made before 0.24): compare them with the source"] : [];
        const listed = loadPeople(root)?.get(by!.toLowerCase());
        const ttl = loadConfig(root).ttl_days;
        willSign(say`this fact as ${by}`, seen, factPoints(now.path, now.frontmatter, now.cert ?? {}, now.cert?.risk === "high" ? ttl.high : ttl.low), warnings);
        const cert = sign(root, abs, by!, str(flags, "note"), await personSigner(flags, by!, listed === undefined ? [] : [listed]), seen);
        const f = readFact(root, abs);
        if (receipts) writeReceipt(root, { kind: "sign", agent: by!, tool: "sign", facts: [factRef(f)] });
        const also = factMeta(f.frontmatter); // stands on the web page when the fact is public
        return out({ ok: true, file: f.path, certificate: cert, ...(also ? { signed_with_text: also } : {}), ...(warnings.length ? { warnings } : {}) }, () => say`${f.path}: signed by ${by}, expires ${cert.expires}${also ? say`\n  signed with the text: ${JSON.stringify(also)}` : ""}`, flags);
      }
      case "get": {
        const rel = pos[0];
        if (!rel) fail("BAD_ARGS", "missing <file>", flags);
        const r = getFact(root, rel!, { mode, agent, receipts });
        return out(r, () => (r.facts[0] ? say`${r.facts[0].valid ? say`✓ valid` : say`⚠ ${r.facts[0].reason}`}\n\n${block(r.facts[0].content ?? "")}` : say`withheld: ${r.withheld[0]?.reason} (use --mode annotate to read it anyway)`), flags);
      }
      case "search": {
        const q = pos.join(" ");
        if (!q) fail("BAD_ARGS", "missing <query>", flags);
        const r = searchFacts(root, q, { mode, agent, receipts, limit: num(flags, "limit") });
        return out(r, () => [...r.facts.map((f) => say`${f.valid ? say`✓` : say`⚠`} ${f.file}${f.reason ? say` (${f.reason})` : ""}\n  ${(f.snippet ?? "").replace(/\s+/g, " ").slice(0, 160)}`), r.withheld.length ? say`\n${r.withheld.length} matching facts withheld (not valid): ${joined(r.withheld.map((w) => say`${w.file} [${w.reason}]`))}` : undefined], flags);
      }
      case "receipts": {
        if (pos[0] === "verify" && str(flags, "format") === "audit-record") {
          // Tamper-Evident Audit Record Contract (docs/audit-record-mapping.md): §2.6 over the records, plus C-REC-1 and C-REC-7.
          const target = pos[1] ?? fail("BAD_ARGS", "missing <records.jsonl>", flags);
          const abs = resolve(target!);
          if (!existsSync(abs)) fail("NOT_FOUND", `not found: ${target}`, flags);
          const AR = await import("./auditrecord");
          const parsed = AR.parseRecordLines(readFileSync(abs));
          if (parsed.error) fail("BAD_ARGS", `${target}: ${parsed.error}`, flags);
          const manifestFile = str(flags, "manifest") ?? (existsSync(abs.replace(/\.jsonl$/, "") + ".manifest.json") ? abs.replace(/\.jsonl$/, "") + ".manifest.json" : undefined);
          if (manifestFile && !existsSync(manifestFile)) fail("NOT_FOUND", `manifest not found: ${manifestFile}`, flags);
          let manifest: unknown;
          if (manifestFile) {
            try {
              manifest = JSON.parse(readFileSync(manifestFile, "utf8"));
            } catch {
              manifest = null; // reported as bad_manifest
            }
          }
          let receipts: { lines: string[]; publicPem: string; gatewayPem?: string; principal?: string } | undefined;
          const file = str(flags, "file");
          if (file) {
            if (!existsSync(file)) fail("NOT_FOUND", `receipt file not found: ${file}`, flags);
            const keyFile = str(flags, "key");
            if (keyFile && !existsSync(keyFile)) fail("NOT_FOUND", `key not found: ${keyFile}`, flags);
            const gwFile = str(flags, "gateway-key");
            if (gwFile && !existsSync(gwFile)) fail("NOT_FOUND", `gateway key not found: ${gwFile}`, flags);
            const publicPem = keyFile ? readFileSync(keyFile, "utf8") : hasFolderKey(root) ? publicKeyPemOfFolder(root) : fail("BAD_ARGS", "--file needs --key <public.pem> outside the folder that wrote the receipts", flags);
            if (flags.principal === true) fail("BAD_ARGS", "--principal needs a value", flags);
            receipts = { lines: readFileSync(file, "utf8").split("\n").filter(Boolean), publicPem: publicPem!, gatewayPem: gwFile ? readFileSync(gwFile, "utf8") : undefined, principal: str(flags, "principal") };
          }
          const v = AR.verifyRecords(parsed.lines, { strict: flags.strict === true, manifest, receipts });
          const warnings = v.warnings.map((w) => say`  warning ${w.warning}: ${w.detail}`);
          out(v, () => [v.ok ? say`✓ ${v.count} audit records (${AR.CANONICAL_FORM}): every event_hash recomputes, the chain is continuous${receipts ? ", each record matches its signed receipt" : ""}${v.proposed_extensions.length ? say`\n  not conformant under C-REC-1 yet: ${joined(v.proposed_extensions)} not registered (--strict fails)` : ""}` : (v.problems.length ? say`✗ ${v.problems.length} problems:\n${joined(v.problems.map((p) => say`  ${p.id} ${p.problem}${p.detail ? say` (${p.detail})` : ""}`), "\n")}` : say`✗ ${v.count} receipts intact, but --strict fails on the warnings below`), ...warnings], flags);
          process.exitCode = v.ok ? 0 : 1;
          return;
        }
        if (pos[0] === "verify" && str(flags, "format") === "scitt") {
          // SCITT signed statements (RECEIPTS.md, SCITT export and witness): COSE signature + payload = the JSONL line.
          const target = pos[1] ?? fail("BAD_ARGS", "missing <dir|file.cose>", flags);
          const abs = resolve(target!);
          if (!existsSync(abs)) fail("NOT_FOUND", `not found: ${target}`, flags);
          const keyFile = str(flags, "key");
          if (keyFile && !existsSync(keyFile)) fail("NOT_FOUND", `key not found: ${keyFile}`, flags);
          const file = str(flags, "file");
          if (file && !existsSync(file)) fail("NOT_FOUND", `receipt file not found: ${file}`, flags);
          const { verifyStatements } = await import("./scitt");
          const isDir = statSync(abs).isDirectory();
          const items = (isDir ? readdirSync(abs).filter((f) => f.endsWith(".cose")).sort().map((f) => join(abs, f)) : [abs]).map((p) => ({ name: basename(p), bytes: readFileSync(p) }));
          const own = file ? { lines: readFileSync(file, "utf8").split("\n").filter(Boolean), problems: [] } : ownLog(root);
          const pub = keyFile ? readFileSync(keyFile, "utf8") : hasFolderKey(root) ? publicKeyPemOfFolder(root) : fail("BAD_ARGS", "--key <public.pem> is required outside the folder that wrote the receipts", flags);
          const v = verifyStatements(items, pub, own.lines, isDir); // also checks the log's own signatures and chain
          v.problems.push(...own.problems);
          v.ok = v.ok && !v.problems.length;
          out(v, () => (v.ok ? say`✓ ${v.count} SCITT statements: COSE signatures intact, each payload is its receipt line, the log's chain is intact` : say`✗ ${v.problems.length} problems:\n${joined(v.problems.map((p) => say`  ${p.id} ${p.problem}${p.detail ? say` (${p.detail})` : ""}`), "\n")}`), flags);
          process.exitCode = v.ok ? 0 : 1;
          return;
        }
        if (pos[0] === "verify") {
          const file = str(flags, "file");
          const keyFile = str(flags, "key");
          if (file && !keyFile) fail("BAD_ARGS", "--file needs --key <public.pem>", flags);
          if (file && !existsSync(file)) fail("NOT_FOUND", `receipt file not found: ${file}`, flags);
          if (keyFile && !existsSync(keyFile)) fail("NOT_FOUND", `key not found: ${keyFile}`, flags);
          const witness = str(flags, "witness");
          const witnessPub = str(flags, "witness-pub");
          if (witness && !witnessPub) fail("BAD_ARGS", "--witness needs --witness-pub <witness public.pem> (the witness key you trust)", flags);
          if (witness && !keyFile) fail("BAD_ARGS", "--witness needs --key <receipt public.pem>: the receipt key you trust. The folder's own key proves nothing after a key swap", flags);
          if (witnessPub && !witness) fail("BAD_ARGS", "--witness-pub needs --witness <file|url>", flags);
          if (witnessPub && !existsSync(witnessPub)) fail("NOT_FOUND", `witness key not found: ${witnessPub}`, flags);
          const keyPem = keyFile ? readFileSync(keyFile, "utf8") : undefined;
          // stet gateway (GATEWAY.md): its act receipts (checked_by gateway) are signed by the gateway key.
          const gwFile = str(flags, "gateway-key");
          if (gwFile && !existsSync(gwFile)) fail("NOT_FOUND", `gateway key not found: ${gwFile}`, flags);
          const gwPem = gwFile ? readFileSync(gwFile, "utf8") : undefined;
          const lines = file ? readFileSync(file, "utf8").split("\n").filter(Boolean) : undefined;
          let v: import("./receipts").VerifyResult & { witness?: import("./witness").WitnessCheck; witness_pinned?: boolean };
          if (lines) v = verifyLines(lines, keyPem!, gwPem);
          else if (keyPem) {
            // The folder's log with a pinned key: the chain is checked with that key too, plus the head kept outside the folder.
            const folder = verifyReceipts(root);
            const own = ownLog(root); // raw lines: a torn line is bad_json, not a crash
            v = verifyLines(own.lines, keyPem, gwPem);
            v.problems.push(...own.problems);
            if (folder.warnings) v.warnings = folder.warnings;
            v.ok = v.problems.length === 0;
          } else v = verifyReceipts(root);
          if (witness) {
            const W = await import("./witness");
            const receiptLines = lines ?? readReceiptLines(root);
            const wpub = readFileSync(witnessPub!, "utf8");
            const pins: import("./witness").WitnessPins = {};
            const head = str(flags, "witness-head");
            if (head !== undefined && !/^[0-9a-f]{64}$/.test(head)) fail("BAD_ARGS", "--witness-head must be a sha256 (64 hex characters)", flags);
            if (head) pins.head = head;
            const minEntries = str(flags, "witness-min-entries");
            if (minEntries !== undefined) {
              if (!/^\d+$/.test(minEntries)) fail("BAD_ARGS", "--witness-min-entries must be a whole number", flags);
              pins.minEntries = Number(minEntries);
            }
            const maxAge = str(flags, "witness-head-max-age");
            if (maxAge !== undefined) {
              if (!/^\d+$/.test(maxAge)) fail("BAD_ARGS", "--witness-head-max-age must be a whole number of seconds", flags);
              pins.headMaxAgeSeconds = Number(maxAge);
            }
            const maxBytes = str(flags, "witness-max-bytes");
            if (maxBytes !== undefined && !/^\d+$/.test(maxBytes)) fail("BAD_ARGS", "--witness-max-bytes must be a whole number", flags);
            let text: string;
            try {
              text = await W.readWitness(witness!, maxBytes ? Number(maxBytes) : undefined);
              if (W.isUrl(witness!)) pins.signedHead = await W.readWitnessHead(witness!, wpub);
            } catch (e) {
              return fail("NOT_FOUND", `cannot read the witness log: ${(e as Error).message}`, flags);
            }
            if (!lines) pins.known = savedWitnessEntries(root, wpub);
            const w = W.checkAgainstWitness(receiptLines, keyPem!, text, wpub, pins);
            v.witness = w;
            v.witness_pinned = w.witness_pinned;
            if (!w.ok) {
              v.ok = false;
              for (const p of w.problems) v.problems.push({ id: p.id, problem: p.problem, ...(p.detail ? { detail: p.detail } : {}) });
            }
          }
          // --strict (since 0.17): warnings (receipts_failed, receipt_lock_held, witness warnings) fail too.
          // Not the head warnings: a new machine or an empty state folder (CI) has no head, and that is no fault of the log.
          if (flags.strict === true && (v.warnings?.some((w) => !w.startsWith("head_")) || v.witness?.warnings.length)) {
            v.ok = false;
            (v as { strict_failed?: boolean }).strict_failed = true;
          }
          const warnings = [...(v.witness?.warnings ?? []).map((w) => say`  warning ${w.warning}: ${w.detail}`), ...(v.warnings ?? []).map((w) => say`  warning ${w}`)];
          out(v, () => [v.ok ? say`✓ ${v.count} receipts, signatures and chain intact${v.witness ? say`, matches ${v.witness.checkpoints} witnessed checkpoints` : ""}` : say`✗ ${v.problems.length} problems:\n${joined(v.problems.map((p) => say`  ${p.id} ${p.problem}${p.detail ? say` (${p.detail})` : ""}`), "\n")}`, ...warnings], flags);
          process.exitCode = v.ok ? 0 : 1;
          return;
        }
        if (pos[0] === "export" && str(flags, "format") === "audit-record") {
          // One audit-record-contract/1 record per act receipt (docs/audit-record-mapping.md). Writes no signature.
          const AR = await import("./auditrecord");
          const file = str(flags, "file");
          if (file && !existsSync(file)) fail("NOT_FOUND", `receipt file not found: ${file}`, flags);
          const keyFile = str(flags, "key");
          if (keyFile && !existsSync(keyFile)) fail("NOT_FOUND", `key not found: ${keyFile}`, flags);
          const publicPem = keyFile ? readFileSync(keyFile, "utf8") : hasFolderKey(root) ? publicKeyPemOfFolder(root) : fail("BAD_ARGS", "--key <public.pem> is required outside the folder that wrote the receipts", flags);
          const gwFile = str(flags, "gateway-key");
          if (gwFile && !existsSync(gwFile)) fail("NOT_FOUND", `gateway key not found: ${gwFile}`, flags);
          if (flags.principal === true) fail("BAD_ARGS", "--principal needs a value", flags);
          let lines = file ? readFileSync(file, "utf8").split("\n").filter(Boolean) : [];
          if (!file) {
            // The folder's own log: also the head kept outside the folder (truncation). The checked lines are exported.
            const folder = verifyReceipts(root, (l) => (lines = l));
            if (!folder.ok) fail("BAD_ARGS", `the receipt log does not verify (${folder.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): nothing exported`, flags);
          }
          let x: ReturnType<typeof AR.exportRecords>;
          try {
            x = AR.exportRecords(lines, { publicPem: publicPem!, gatewayPem: gwFile ? readFileSync(gwFile, "utf8") : keyFile ? undefined : gatewayPemOfFolder(root), principal: str(flags, "principal") });
          } catch (e) {
            return fail("BAD_ARGS", e as Error, flags);
          }
          if (!x.records.length) fail("NOT_FOUND", `no act receipts to export (${lines.length} receipts, none of kind act)`, flags);
          if (flags.out === true) fail("BAD_ARGS", "--out needs a value", flags);
          const target = exportTarget(root, resolve(str(flags, "out") ?? join(stetDir(root), "audit-records.jsonl")), flags, file, AR_FILES);
          const manifestFile = exportTarget(root, target.replace(/\.jsonl$/, "") + ".manifest.json", flags, file, AR_FILES);
          writeExport(root, target, flags, (w) => x.lines.forEach((l) => w(l + "\n")));
          writeExport(root, manifestFile, flags, (w) => w(JSON.stringify(AR.manifestFor(), null, 2) + "\n"));
          const head = x.records[x.records.length - 1]!.event_hash;
          return out({ ok: true, file: target, manifest: manifestFile, count: x.records.length, head, skipped: x.skipped, canonical_form: AR.CANONICAL_FORM }, () => say`Wrote ${x.records.length} audit records (${AR.CANONICAL_FORM}, extension ${AR.STET_EXTENSION}) to ${target}\n  head ${head}${x.skipped.length ? say`\n  skipped (not act): ${joined(x.skipped.map((s) => say`${s.count} ${s.kind}`))}` : ""}\n  Manifest: ${manifestFile}\n  Check them with: ${paste(`stet receipts verify --format audit-record ${shellWord(target, "file")} --file receipts.jsonl --key public.pem`)}`, flags);
        }
        if (pos[0] === "export" && str(flags, "format") === "ocsf") {
          // One OCSF event line per receipt, for a SIEM (RECEIPTS.md, Receipts in your SIEM). Writes a file, no signature, no network.
          // A log that does not verify exports nothing, as --format audit-record above.
          const O = await import("./ocsf");
          for (const k of ["file", "key", "gateway-key", "out", "since", "after"]) if (flags[k] === true) fail("BAD_ARGS", `--${k} needs a value`, flags);
          const file = str(flags, "file");
          if (file && !existsSync(file)) fail("NOT_FOUND", `receipt file not found: ${file}`, flags);
          const keyFile = str(flags, "key");
          if (keyFile && !existsSync(keyFile)) fail("NOT_FOUND", `key not found: ${keyFile}`, flags);
          const keyDir = join(stetDir(root), "keys");
          const folderPub = join(keyDir, "public.pem");
          const publicPem = keyFile ? readFileSync(keyFile, "utf8") : hasFolderKey(root) && existsSync(folderPub) ? publicKeyPemOfFolder(root) : fail("BAD_ARGS", "--key <public.pem> is required outside the folder that wrote the receipts", flags);
          // The gateway key only from the flag: a gateway.pub.pem in the folder can be put there by whoever can write the folder.
          const gwFile = str(flags, "gateway-key");
          if (gwFile && !existsSync(gwFile)) fail("NOT_FOUND", `gateway key not found: ${gwFile}`, flags);
          const since = str(flags, "since");
          const afterArg = str(flags, "after");
          if (since !== undefined && afterArg !== undefined) fail("BAD_ARGS", "--since or --after, not both", flags);
          const sinceMs = since === undefined ? undefined : (O.parseSince(since) ?? fail("BAD_ARGS", "--since must be a UTC day or an ISO time with seconds and Z or an offset, like 2026-12-01 or 2026-12-01T10:00:00Z", flags));
          const after = afterArg === undefined ? undefined : (O.parseAfter(afterArg) ?? fail("BAD_ARGS", "--after must be the log_head_sha256 that the last run printed (64 hex characters)", flags));
          if (file && str(flags, "out") === undefined) fail("BAD_ARGS", "--file needs --out <events.jsonl>: the default place is inside the folder that wrote the receipts", flags);
          const target = exportTarget(root, resolve(str(flags, "out") ?? join(stetDir(root), "ocsf-events.jsonl")), flags, file, ["ocsf-events.jsonl"]);
          // From here a failed run must not leave an earlier export in place: a forwarder could not tell it from a fresh one.
          const failRun = (code: string, message: string): never => {
            let moved = "";
            // Only a file that is an OCSF export of Stet is renamed or removed: a wrong --out must never cost another file.
            const isExport = () => {
              try {
                const fd = openSync(target, "r");
                try {
                  const buf = Buffer.alloc(1 << 20);
                  const first = buf.toString("utf8", 0, readSync(fd, buf, 0, buf.length, 0)).split("\n")[0]!;
                  const o = JSON.parse(first) as { metadata?: { product?: { name?: unknown } } } | null;
                  return typeof o === "object" && o !== null && o.metadata?.product?.name === "Stet";
                } finally {
                  closeSync(fd);
                }
              } catch {
                return false;
              }
            };
            if (existsSync(target) && !isExport()) moved = ` The file at ${target} is not a Stet OCSF export: it was left as it is. It is NOT from this run.`;
            else if (existsSync(target)) {
              const stale = `${target}.stale`;
              const had = existsSync(stale);
              try {
                renameSync(target, stale);
                moved = ` The earlier ${target} is now ${stale}${had ? " (it replaced an older .stale file)" : ""}.`;
              } catch (e) {
                // No earlier export may stay at --out after a failed run: a forwarder would take it for a fresh one.
                try {
                  unlinkSync(target);
                  moved = ` The earlier ${target} could not be renamed to ${stale} (${(e as NodeJS.ErrnoException).code ?? "error"}), so it was removed.`;
                } catch (e2) {
                  moved = ` WARNING: the earlier ${target} could not be renamed to ${stale} or removed (${(e2 as NodeJS.ErrnoException).code ?? "error"}): it is still there and it is NOT from this run.`;
                }
              }
            }
            return fail(code, message + moved, flags);
          };
          let lines = file ? readFileSync(file, "utf8").split("\n").filter(Boolean) : [];
          if (!file) {
            // The folder's own log: also the head kept outside the folder (truncation). That check reads the folder's public.pem.
            // The lines that were checked are the ones to export: the log is not read again.
            if (!existsSync(folderPub)) fail("BAD_ARGS", `${folderPub} is missing: export a copy of the log with --file <receipts.jsonl> --key <public.pem> --out <events.jsonl>`, flags);
            const folder = verifyReceipts(root, (l) => (lines = l));
            if (!folder.ok) failRun("BAD_ARGS", `the receipt log does not verify (${folder.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): nothing exported`);
          }
          const headChecked = !file && readHead(root) !== undefined;
          if (!lines.length) failRun("NOT_FOUND", "no receipts to export");
          // Ids that are not agent:… (config publish.people): as written only with `show`. Else this folder's keyed
          // pseudonym for person:… ids, when the key for it is there already: an export never writes into .stet.
          // Anything else is person:redacted.
          const canPseudonym = existsSync(hardwarePath(keyDir)) ? existsSync(join(keyDir, "hmac.key")) && existsSync(folderPub) : existsSync(join(keyDir, "private.pem")) && existsSync(folderPub);
          const people = loadConfig(root).publish.people === "show" ? "show" : canPseudonym ? "pseudonym (this folder's key)" : "redacted";
          const person = people === "show" ? (id: string) => id : people === "redacted" ? undefined : (id: string) => (id.startsWith("person:") ? pseudonym(root, id) : O.REDACTED_PERSON);
          let x: import("./ocsf").OcsfSummary;
          try {
            let sum: import("./ocsf").OcsfSummary | undefined;
            writeExport(root, target, flags, (w) => {
              sum = O.streamOcsf(lines, { publicPem: publicPem!, gatewayPem: gwFile ? readFileSync(gwFile, "utf8") : undefined, keySource: keyFile ? "flag" : "folder", headChecked, sinceMs, after, person, productVersion: VERSION }, (l) => w(l + "\n"));
            });
            x = sum!;
          } catch (e) {
            const m = (e as Error).message;
            return failRun("BAD_ARGS", m + (m.includes("bad_signature") && !gwFile ? ". If stet gateway signs receipts here, pass --gateway-key <gateway.pub.pem> (a key in the folder is not used)" : ""));
          }
          return out(
            { ok: true, file: target, count: x.count, receipts: x.total, skipped: x.skipped, unmappable: x.unmappable, ts_backwards: x.ts_backwards, ts_future: x.ts_future, since: sinceMs === undefined ? undefined : new Date(sinceMs).toISOString(), after, ocsf_version: O.OCSF_VERSION, by_class: x.by_class, people, key_source: keyFile ? "flag" : "folder", head_checked: headChecked, log_count: x.log_count, log_head_sha256: x.log_head_sha256 },
            () =>
              say`Wrote ${x.count} OCSF ${O.OCSF_VERSION} events (${x.total} receipts verified${x.skipped ? say`, ${x.skipped} left out by --${after === undefined ? "since" : "after"}` : ""}) to ${target}${x.unmappable ? say`\n  ${x.unmappable} receipts could not be mapped in full: severity High (unmapped.stet.unmappable)` : ""}${x.ts_backwards ? say`\n  ${x.ts_backwards} receipts are out of time order (unmapped.stet.ts_backwards)` : ""}${x.ts_future ? say`\n  ${x.ts_future} receipts have a time in the future (unmapped.stet.ts_future)` : ""}\n  person ids: ${people}\n  log: ${x.log_count} receipts, head ${x.log_head_sha256}\n  Next run: ${paste(`stet receipts export --format ocsf --after ${x.log_head_sha256} --out <new file>`)}\n  An export of the signed log, not a live feed. Check an event later: unmapped.stet.receipt_sha256 is the sha256 of its receipt line.`,
            flags,
          );
        }
        if (pos[0] === "export") {
          if (str(flags, "format") !== "scitt") fail("BAD_ARGS", "--format scitt, --format audit-record or --format ocsf", flags);
          const { defaultIssuer, exportStatements, statementFile } = await import("./scitt");
          const { folderPrivateKey } = await import("./receipts");
          if (!hasFolderKey(root)) fail("NOT_FOUND", "no folder key in .stet/keys: only the folder that wrote the receipts can sign statements", flags);
          const issuer = defaultIssuer(root, str(flags, "issuer")) ?? fail("BAD_ARGS", "--issuer <agent id or URL> is required (no agent id in .stet/agent/request.json)", flags);
          const file = str(flags, "file");
          if (file && !existsSync(file)) fail("NOT_FOUND", `receipt file not found: ${file}`, flags);
          const own = file ? { lines: readFileSync(file, "utf8").split("\n").filter(Boolean), problems: [] } : ownLog(root);
          const lines = own.lines;
          const chain = verifyLines(lines, publicKeyPemOfFolder(root));
          chain.problems.push(...own.problems); // the folder's own log: also the head kept outside the folder
          chain.ok = !chain.problems.length;
          if (!chain.ok) fail("BAD_ARGS", `the receipt log does not verify (${chain.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): nothing exported`, flags);
          let stmts: ReturnType<typeof exportStatements>;
          try {
            stmts = exportStatements(lines, folderPrivateKey(root), issuer!);
          } catch (e) {
            return fail("BAD_ARGS", e as Error, flags);
          }
          const dir = resolve(str(flags, "out") ?? join(stetDir(root), "scitt"));
          mkdirSync(dir, { recursive: true });
          for (const s of stmts) writeResult(root, join(dir, statementFile(s)), s.bytes, flags);
          return out({ ok: true, dir, count: stmts.length, issuer }, () => say`Wrote ${stmts.length} SCITT signed statements (COSE_Sign1, ${publicKeyAlg(publicKeyPemOfFolder(root)) === "p256" ? "ES256" : "EdDSA"}) to ${dir}\n  Check them with: ${paste(`stet receipts verify --format scitt ${shellWord(dir, "folder")} --key public.pem --file receipts.jsonl`)}`, flags);
        }
        if (pos[0] === "anchor") {
          const witness = str(flags, "witness") ?? fail("BAD_ARGS", "--witness <file|url> is required", flags);
          const { defaultIssuer } = await import("./scitt");
          const agentId = defaultIssuer(root, str(flags, "issuer")) ?? fail("BAD_ARGS", "--issuer <agent id> is required (no agent id in .stet/agent/request.json)", flags);
          if (!hasFolderKey(root)) fail("NOT_FOUND", "no folder key in .stet/keys", flags);
          let lines: string[] = []; // the lines that were checked are the ones that are signed
          const chain = verifyReceipts(root, (checked) => (lines = checked));
          if (!chain.ok) fail("BAD_ARGS", `the receipt log does not verify (${chain.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): not anchoring it`, flags);
          if (!chain.count) fail("BAD_ARGS", "no receipts yet", flags);
          const W = await import("./witness");
          const url = W.isUrl(witness!);
          const wpubFile = str(flags, "witness-pub");
          const wkeyFile = str(flags, "witness-key");
          if (url && !wpubFile) fail("BAD_ARGS", "a URL witness needs --witness-pub <witness public.pem> (the witness key you trust)", flags);
          if (!url && !wkeyFile) fail("BAD_ARGS", "a file witness needs --witness-key <witness private.pem> (stet witness keygen --out <dir>)", flags);
          for (const f of [wpubFile, wkeyFile]) if (f && f !== "-" && !existsSync(f)) fail("NOT_FOUND", `key not found: ${f}`, flags);
          const { writeCheckpoint } = await import("./proofs");
          const { publicKeyPem } = await import("./receipts");
          const { consistencyPath } = await import("./merkle");
          const { publicPemOf } = await import("./keys");
          let entry: import("./witness").WitnessEntry;
          let wpub: string;
          try {
            const wkey = wkeyFile ? loadPrivateKey(wkeyFile) : undefined;
            wpub = url ? readFileSync(wpubFile!, "utf8") : publicPemOf(wkey!);
            const key = publicKeyPem(root);
            // The last size this witness signed for our key: the new checkpoint must extend it (consistency proof).
            const text = url ? await W.readWitness(witness!) : existsSync(resolve(witness!)) ? readFileSync(resolve(witness!), "utf8") : "";
            const last = W.lastFor(text, wpub, key);
            if (last && last.checkpoint.size > lines.length) throw new Error(`the witness has ${last.checkpoint.size} receipts, this log only ${lines.length} (truncated)`);
            const checkpoint = writeCheckpoint(root, lines);
            const req: import("./witness").WitnessRequest = { v: 1, type: "stet-witness-request", agent: agentId!, key, checkpoint };
            if (last && checkpoint.size > last.checkpoint.size) req.consistency = { from_size: last.checkpoint.size, path: consistencyPath(lines.slice(0, checkpoint.size), last.checkpoint.size) };
            entry = url ? await W.submitWitness(witness!, req, wpub) : W.appendWitness(resolve(witness!), req, wkey!);
          } catch (e) {
            return fail("WITNESS", e as Error, flags);
          }
          saveWitnessEntry(root, entry);
          return out({ ok: true, witness, seq: entry.seq, size: entry.checkpoint.size, root: entry.checkpoint.root, last: entry.checkpoint.last, witness_entry_sha256: sha(JSON.stringify(entry)) }, () => say`✓ anchored ${entry.checkpoint.size} receipts (head ${entry.checkpoint.last.slice(0, 16)}…) as witness entry ${entry.seq + 1}\n  Check later with: ${paste(`stet receipts verify ${shellFlag("witness", witness) ?? "--witness <witness>"} --witness-pub <witness public.pem> --key <receipt public.pem>`)}`, flags);
        }
        if (pos[0] === "checkpoint") {
          const { writeCheckpoint } = await import("./proofs");
          const c = writeCheckpoint(root);
          return out(c, () => say`✓ signed checkpoint over ${c.size} receipts, root ${c.root.slice(0, 16)}…`, flags);
        }
        if (pos[0] === "prove") {
          const id = pos[1] ?? fail("BAD_ARGS", "missing <receipt-id> (see stet receipts --json)", flags);
          const { proveReceipt } = await import("./proofs");
          const p = proveReceipt(root, id!);
          const file = str(flags, "out");
          if (file) writeFileSync(resolve(file), JSON.stringify(p, null, 2) + "\n");
          return out(file ? { ok: true, file, index: p.index, size: p.checkpoint.size } : p, () => say`${file ? say`Wrote ${file}: ` : ""}receipt ${p.index + 1} of ${p.checkpoint.size}, ${p.path.length} hashes. Check it with: stet receipts verify-proof <file> --key public.pem`, flags);
        }
        if (pos[0] === "verify-proof") {
          const f = pos[1] ?? fail("BAD_ARGS", "missing <proof.json>", flags);
          const keyFile = str(flags, "key");
          const { verifyProof, proofKey } = await import("./proofs");
          const v = verifyProof(parseSigned(readFileSync(resolve(f!), "utf8")) as Parameters<typeof verifyProof>[0], keyFile ? readFileSync(resolve(keyFile), "utf8") : proofKey(root));
          out(v, () => (v.valid ? say`✓ receipt ${v.receipt?.id} (${v.receipt?.kind} by ${v.receipt?.agent}) is in the signed log` : say`✗ ${joined(v.problems, "; ")}`), flags);
          process.exitCode = v.valid ? 0 : 1;
          return;
        }
        if (pos[0] === "compare") {
          const fa = pos[1] ?? fail("BAD_ARGS", "missing <a> <b>: two receipt files (one receipt line each, or proofs from stet receipts prove)", flags);
          const fb = pos[2] ?? fail("BAD_ARGS", "missing <b>: a second receipt file", flags);
          const keyFile = str(flags, "key") ?? fail("BAD_ARGS", "--key <public.pem> is required: pin the log's receipt key (a key read from the receipts proves nothing)", flags);
          const gwFile = str(flags, "gateway-key");
          const { compareReceipts, receiptFromText } = await import("./compare");
          let a, b;
          try {
            a = receiptFromText(readFileSync(resolve(fa!), "utf8"));
            b = receiptFromText(readFileSync(resolve(fb!), "utf8"));
          } catch (e) {
            fail("BAD_ARGS", e as Error, flags);
          }
          const c = compareReceipts(a!, b!, readFileSync(resolve(keyFile!), "utf8"), gwFile ? readFileSync(resolve(gwFile), "utf8") : undefined);
          const pos2 = (x?: { seq?: number; id: string }) => (x ? `${x.id}${x.seq !== undefined ? ` (seq ${x.seq})` : ""}` : "");
          out(c, () => (c.ok ? say`✓ ${c.result === "same" ? "the same receipt" : say`two different places in one log: ${pos2(c.a)} and ${pos2(c.b)}`}` : say`✗ ${joined(c.problems, "; ")}`), flags);
          // 3 = two signed lines claim one place (rewrite, equivocation, fork); 1 = mixed_signers (cannot judge);
          // 2 = a receipt did not verify or is malformed.
          process.exitCode = c.ok ? 0 : c.result === "mixed_signers" ? 1 : c.result ? 3 : 2;
          return;
        }
        if (pos[0] === "accept-head") {
          personOnly("stet receipts accept-head", flags);
          const reason = str(flags, "reason") ?? fail("BAD_ARGS", 'why is the log right as it is? usage: stet receipts accept-head --reason "restored from the backup of Monday"', flags);
          const r = acceptLog(root, agent, reason!);
          return out({ ok: true, ...r }, () => say`✓ accepted the log as it is (${r.accepted}). The reason is in receipt ${r.receipt}`, flags);
        }
        if (pos[0] === "query") {
          const text = pos.slice(1).join(" ");
          if (!text) fail("BAD_ARGS", "missing <search text>", flags);
          if (!hasFolderKey(root)) fail("NOT_FOUND", "no folder key in .stet/keys: only the folder that wrote the receipts can match a query", flags);
          const h = queryHmac(root, text);
          const hits = readReceipts(root).map((r) => r.receipt).filter((r) => r.query === h || r.query === text || (r.tool === "fetch" && r.query === shownUrl(text)));
          return out({ query_hmac: h, count: hits.length, receipts: hits }, () => say`${hits.length} receipts for this search text (${h.slice(0, 24)}…)\n${joined(hits.map((r) => say`${r.ts} ${r.agent} → ${joined(r.facts.map((f) => f.file), ", ", "(no facts served)")}`), "\n")}`, flags);
        }
        const all = readReceipts(root).map((r) => r.receipt);
        const last = all.slice(-(num(flags, "limit") ?? 20));
        return out({ count: all.length, receipts: last }, () => joined(last.map((r) => say`${r.ts} ${pad(r.kind, 6)} ${receiptText(r)}`), "\n", "No receipts yet."), flags);
      }
      case "publish": {
        const origin = str(flags, "origin");
        if (!origin) fail("BAD_ARGS", "--origin <domain> is required (the domain that will serve the file)", flags);
        const { doc, skipped, meta, sources } = buildFactsDoc(root, origin!);
        const none = doc.facts.length ? undefined : skipped.length ? "No fact goes out: each public one was skipped, see why below" : "No fact goes out: none is marked public. Add `public: true` under `stet:` in the front matter of each fact that other companies may read, then publish again";
        const outDir = resolve(str(flags, "out") ?? root);
        const path = writeFactsDoc(outDir, doc);
        const disc = writeDiscovery(outDir, doc, { headers: flags.headers === true });
        return out({ ok: true, path, ...disc, valid_until: doc.valid_until, published: doc.facts.map((f) => f.path), skipped, meta, sources, ...(none ? { note: none } : {}) }, () => [
          none ? say`${none}` : undefined,
          say`Wrote ${path}: ${doc.facts.length} public facts${doc.valid_until ? say`, valid until ${doc.valid_until}` : ""}`,
          ...skipped.map((x) => say`  skipped ${x.file} (${x.reason})`),
          ...sources.map((x) => say`  source of ${x.file}: ${x.source}`),
          ...(sources.length < doc.facts.length ? [say`  ${doc.facts.length - sources.length} sources go out as "internal" (another host than ${origin}: publish.sources in .stet/config.yml)`] : []),
          ...meta.map((x) => say`  ${x.published ? "warning" : "without title and jsonld"}: ${x.file} (${x.why}). Look at them, then run:\n    ${paste(x.next)}`),
          say`Wrote ${disc.head}: put it in the <head> of every page`,
          disc.llms ? say`Added a line to ${disc.llms}` : say`No llms.txt in ${outDir}; add this line to yours:\n  ${LLMS_LINE}`,
          disc.headers ? say`Wrote ${disc.headers} (Cloudflare Pages / Netlify format)` : say`Add --headers to write cache and Link headers (_headers)`,
          say`Serve it at https://${origin}/.well-known/stet.json and run publish again before ${doc.valid_until ?? "the facts expire"}`,
        ], flags);
      }
      case "value": {
        const subject = pos.join(" ").trim().toLowerCase();
        if (!subject) fail("BAD_ARGS", "missing <subject>", flags);
        const files = scan(root);
        const conflicted = conflictedPaths(files);
        const hits = files.filter((f) => f.cert?.subject?.toLowerCase() === subject && f.cert.value !== undefined);
        const valid = hits.filter((f) => factValidity(f).valid && !conflicted.has(f.path));
        if (valid.length !== 1) {
          const why = !hits.length ? "no fact with this subject" : conflicted.size && hits.some((f) => conflicted.has(f.path)) ? "conflicting facts" : "no valid fact (expired, changed, unsigned or unconfirmed)";
          if (flags.json === true || !process.stdout.isTTY) printJson({ ok: false, subject, error: why, files: hits.map((f) => f.path) });
          else warn(say`stet: ${subject}: ${why}`);
          process.exitCode = 1;
          return;
        }
        const f = valid[0]!;
        if (flags.json === true) return printJson({ ok: true, subject, value: f.cert!.value, file: f.path, expires: f.cert!.expires });
        printValue(f.cert!.value!);
        return;
      }
      case "fetch": {
        const target = pos[0];
        if (!target) fail("BAD_ARGS", "missing <domain|url>", flags);
        const keyFile = str(flags, "key");
        if (keyFile && !existsSync(keyFile)) fail("NOT_FOUND", `no such key file: ${keyFile}`, flags);
        const r = await fetchVerified(root, target!, { mode, agent, receipts, key: keyFile ? readFileSync(keyFile, "utf8") : undefined, acceptNewKey: flags["accept-new-key"] === true });
        const { url, problems, warnings, facts: served, withheld } = r;
        const v = { ok: r.ok, problems };
        out(r, () => [
          v.ok ? say`✓ ${url}: signature and hashes ok` : say`✗ ${url}: ${joined(v.problems, "; ")}`,
          ...(warnings ?? []).map((w) => say`warning: ${w}`),
          ...served.map((f) => say`${f.valid ? say`✓` : say`⚠`} ${f.path}${f.reason ? say` (${f.reason})` : ""}${f.value ? say`: ${f.value}` : ""}`),
          ...withheld.map((w) => say`withheld ${w.file} (${w.reason})`),
        ], flags);
        process.exitCode = v.ok ? 0 : 1;
        return;
      }
      case "deal":
        return await dealCommand(root, pos, flags);
      case "act":
        return await actCommand(root, pos, flags);
      case "behave":
        return await behaveCommand(root, pos, flags);
      case "pin": {
        personOnly("stet pin", flags);
        // A person reviewed .stet/people.yml and risk.high_paths: record this policy outside the folder.
        // The folder has a key, or this path had one (deleted and made new): make the key pair whole, then pin.
        if (folderId(root) || pathPinned(root)) ensureKeys(root, true);
        else fail("NOT_FOUND", "this folder has no key yet: run stet init", flags);
        const p = writePin(root) ?? fail("BAD_KEYS", `${join(stetDir(root), "keys", "public.pem")} is not a public key: put the right key files back`, flags);
        return out({ ok: true, ...p }, () => say`✓ pinned the signing policy ${p!.policy_sha256.slice(0, 16)}… in ${p!.path}\n  For CI or a server, set STET_POLICY_SHA256=${p!.policy_sha256}`, flags);
      }
      case "keys":
        return await keysCommand(root, pos, flags);
      case "witness": {
        if (pos[0] !== "keygen") return fail("BAD_ARGS", "witness commands: keygen", flags);
        const dir = resolve(str(flags, "out") ?? fail("BAD_ARGS", "--out <dir> is required (keep the witness key away from the operator's folder)", flags));
        if (isInside(dir, root)) fail("BAD_ARGS", "--out must be outside the fact folder: the private key must never be committed", flags);
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        const priv = join(dir, "witness.pem");
        const pub = join(dir, "witness.pub.pem");
        if (existsSync(priv)) fail("BAD_ARGS", `${priv} exists: not overwriting a key`, flags);
        const k = generateEd25519();
        writeFileSync(priv, k.privatePem, { mode: 0o600 });
        writeFileSync(pub, k.publicPem);
        return out({ ok: true, private: priv, public: pub, fingerprint: keyFingerprint(k.publicPem) }, () => say`Wrote ${priv} (keep it private) and ${pub}\n  Give ${pub} to whoever verifies the receipts.`, flags);
      }
      case "mandate": {
        const sub = pos[0];
        const file = pos[1];
        if (sub === "new" && file) return await newMandate(file, flags);
        if ((sub !== "sign" && sub !== "verify") || !file) fail("BAD_ARGS", "usage: stet mandate new <mandate.json> --agent agent:<domain>/<name> --by person:<email> --action <a,b>  ·  stet mandate sign <mandate.json> --by person:<email> --key <private.pem>|-  ·  stet mandate verify <mandate.json> [--pub <person.pub.pem>]", flags);
        if (sub === "sign") {
          personOnly("stet mandate sign", flags, "");
          const by = str(flags, "by") ?? fail("BAD_ARGS", "--by person:<email> is required", flags);
          const listed = loadPeople(root)?.get(by!.toLowerCase());
          const seen = mandateToSign(file!);
          // As Stet reads it: \\u0070 in the file is a p. The parser refused a key that stands there twice.
          willSign(say`this mandate as ${by}`, JSON.stringify(JSON.parse(seen.toString("utf8")), null, 2), { file, sha256: sha(seen) });
          const r = signMandate(root, file!, by!, (await personSigner(flags, by!, listed === undefined ? [] : [listed], "--key <private.pem> (or - for stdin), or --sign-cmd <command>, is required: a mandate signature is always keyed"))!, undefined, seen);
          return out({ ok: true, file: r.file, mandate_sha256: r.sig.mandate_sha256, signed_by: r.sig.signed_by }, () => say`Signed ${file} as ${r.sig.signed_by}: wrote ${r.file} (mandate sha256 ${r.sig.mandate_sha256.slice(0, 16)}…)`, flags);
        }
        const pubFile = str(flags, "pub");
        // Since 0.24: the mandate itself is checked first (strict parser), also when it has no signature file.
        const fileProblem = mandateFileProblem(file!);
        const st: ReturnType<typeof mandateSigStatus> = fileProblem ? { status: "bad", why: fileProblem } : mandateSigStatus(root, file!, pubFile ? readFileSync(resolve(pubFile), "utf8") : undefined);
        out({ file, ...st, key_from: pubFile ? "--pub (given by the caller)" : ".stet/people.yml" }, () => (st.status === "signed" ? say`✓ signed by ${st.signed_by} on ${st.signed_at}${pubFile ? " (with the key you gave in --pub; not checked against .stet/people.yml)" : ""}` : st.status === "unsigned" ? say`• not signed: the responsible person runs ${paste(`stet mandate sign ${shellWord(file, "file")} --by <person> --key <private.pem>`)}` : fileProblem ? say`✗ bad mandate: ${st.why}` : say`✗ bad signature: ${st.why}`), flags);
        process.exitCode = st.status === "signed" ? 0 : 1;
        return;
      }
      case "payee":
        return await payeeCommand(root, pos, flags);
      case "person": {
        const sub = pos[0];
        if (sub === "keygen" || sub === "lock") {
          // lock (since 0.25): a password for a key that the person has already. Only a person knows a password to type.
          if (sub === "lock") personOnly("stet person lock", flags);
          const dir = resolve(str(flags, "out") ?? fail("BAD_ARGS", "--out <dir> is required (keep the private key out of the fact folder)", flags));
          if (isInside(dir, root)) fail("BAD_ARGS", "--out must be outside the fact folder: the private key must never be committed", flags);
          if ([flags.password, flags["no-password"]].some((x) => typeof x === "string")) fail("BAD_ARGS", "--password and --no-password take no value: Stet asks for the password on the terminal. When you typed a real one here, take another", flags);
          if (flags.password === true && flags["no-password"] === true) fail("BAD_ARGS", "use --password or --no-password, not both", flags);
          const priv = join(dir, "person.pem");
          const pub = join(dir, "person.pub.pem");
          for (const f of [priv, pub]) if (existsSync(f)) fail("BAD_ARGS", `${f} exists: not overwriting a key`, flags);
          const S = await import("./secretkey");
          let k: { privatePem: string; publicPem: string };
          if (sub === "lock") {
            const from = loadPrivateKey(str(flags, "key") ?? fail("BAD_ARGS", "--key <private.pem>|- is required: the key that gets a password", flags));
            k = { privatePem: from.export({ type: "pkcs8", format: "pem" }).toString(), publicPem: publicPemOf(from) };
          } else k = generateEd25519();
          // A person at a terminal gets a password unless they say no. A script has nobody to ask: it gets an open key and a warning.
          const locked = sub === "lock" || flags.password === true || (flags["no-password"] !== true && process.stdin.isTTY === true && !process.env.STET_AGENT?.trim() && S.canAsk());
          const text = locked ? S.lockKey(k.privatePem, S.askNewPassword()) : k.privatePem;
          mkdirSync(dir, { recursive: true, mode: 0o700 });
          writeFileSync(priv, text, { mode: 0o600, flag: "wx" });
          writeFileSync(pub, k.publicPem, { flag: "wx" });
          const warnings = locked ? [] : ["the key file has no password: an agent that runs as you can read it and sign for you. Give it one (stet person lock), or keep the key where no agent runs (llm/keys.md)"];
          const next = sub === "lock" ? say`Try it once, then delete the file without a password yourself. Nobody can open the key without the password, also not Stet.` : say`Next: ${paste(`stet person add person:<email> --pub ${shellWord(pub, "file")}`)}`;
          return out({ ok: true, private: priv, public: pub, fingerprint: keyFingerprint(k.publicPem), password: locked, ...(warnings.length ? { warnings } : {}) }, () => say`Wrote ${priv} (${locked ? "with a password" : "keep it private"}) and ${pub}${joined(warnings.map((w) => say`\n  warning: ${w}`), "")}\n  ${next}`, flags);
        }
        if (sub === "leave" || sub === "replace") {
          personOnly(sub === "leave" ? "stet person leave" : "stet person replace", flags);
          const id = pos[1] ?? fail("BAD_ARGS", "missing person:<email>", flags);
          const pubFile = str(flags, "pub");
          if (sub === "replace" && !pubFile) fail("BAD_ARGS", "--pub <the new public.pem> is required", flags);
          if (sub === "leave" && pubFile) fail("BAD_ARGS", "--pub goes with stet person replace: a person who leaves gets no new key", flags);
          const pem = pubFile ? readFileSync(resolve(pubFile), "utf8") : undefined;
          const { leavePerson, planLeave } = await import("./people");
          const confirm = str(flags, "confirm");
          const r = confirm === undefined ? planLeave(root, id, pem) : leavePerson(root, id, confirm, pem);
          const mandates = mandatesOf(root, flags, id.toLowerCase());
          const todo = [
            ...(r.signers_left.length ? [] : ["nobody is left who can sign: add another person first"]),
            ...mandates.flatMap((m) => [
              ...(m.signed_by ? [sub === "leave" ? `${m.file} is signed by this person (signed_by): Stet denies each call under it until a new mandate names another person, who signs it` : `${m.file} is signed with the old key: Stet denies each call under it until this person signs it again (stet mandate sign)`] : []),
              ...(m.approver ? [`${m.file} lists the old key under approvers: it can still approve calls until there is a new mandate, signed again.${m.only_approver ? " There is no other approver in it" : ""}`] : []),
              "a new mandate or a new signature on it needs a new certificate too, when the agent has one",
            ]),
          ];
          const again = pubFile ? command(`stet person replace ${shellWord(id, "person")} --pub ${shellWord(pubFile, "file")} --confirm ${r.confirm}`) : command(`stet person leave ${shellWord(id, "person")} --confirm ${r.confirm}`);
          const list = joined(r.keeps.map((k) => say`\n  ${k.file}  signed ${k.signed}, valid until ${k.expires}`), "");
          return out({ ok: true, written: confirm !== undefined, ...r, mandates, ...(todo.length ? { warnings: todo } : {}), ...(confirm === undefined ? { next: again.exact() } : {}) }, () => say`${confirm === undefined ? "Nothing is changed yet. This would happen:" : "Done:"} ${sub === "leave" ? say`${id} signs nothing new.` : say`${id} signs with the new key only.`} ${r.keeps.length ? say`These facts stay valid until they expire. Look for one that this person should not have signed:${list}` : "No valid fact has their signature."}${joined(todo.map((w) => say`\n  warning: ${w}`), "")}${confirm === undefined ? say`\n  To do it: ${again}` : ""}`, flags);
        }
        if (sub === "revoke") {
          personOnly("stet person revoke", flags);
          const id = pos[1] ?? fail("BAD_ARGS", "missing person:<email>", flags);
          const { revokePerson } = await import("./people");
          const r = revokePerson(root, id);
          const mandates = mandatesOf(root, flags, r.id);
          const todo = mandates.filter((m) => m.approver).map((m) => `${m.file} still lists this key as an approver. In this folder it approves nothing any more. Where this folder is not used (another gateway, a copy) it still does: stop the agent there (stet act stop) until it has a new mandate and a new certificate`);
          return out({ ok: true, ...r, mandates, ...(todo.length ? { warnings: todo } : {}) }, () => say`Revoked ${r.keys.length} key(s) of ${id}. ${r.stops.length ? say`These facts are not served any more, another person signs them again:${joined(r.stops.map((k) => say`\n  ${k.file}`), "")}` : "No valid fact had their signature."}${joined(todo.map((w) => say`\n  warning: ${w}`), "")}`, flags);
        }
        if (sub === "add") {
          personOnly("stet person add", flags);
          const id = pos[1] ?? fail("BAD_ARGS", "missing person:<email>", flags);
          const pub = str(flags, "pub") ?? fail("BAD_ARGS", "--pub <public.pem> is required", flags);
          const r = addPerson(root, id, readFileSync(resolve(pub), "utf8"));
          return out({ ok: true, ...r }, () => say`Added ${id} (key ${r.fingerprint.slice(0, 16)}…) to ${r.path}. Commit it through a reviewed pull request.`, flags);
        }
        if (sub === "list" || !sub) {
          const { loadPeopleFile } = await import("./people");
          const f = loadPeopleFile(root);
          const people = f?.people;
          const list = people ? [...people].map(([id, key]) => ({ id, fingerprint: keyFingerprint(key) })) : [];
          const former = (f?.former ?? []).map((x) => ({ id: x.id, fingerprint: keyFingerprint(x.key), since: x.since, why: x.why, signatures: x.signatures.length }));
          const warnings = list.length === 1 ? [`only ${list[0]!.id} can sign: when this person is away or loses the key, nobody can. List a second person`] : [];
          return out({ file: people ? peoplePath(root) : null, people: list, ...(former.length ? { former } : {}), ...(f?.revoked.length ? { revoked: f.revoked } : {}), ...(warnings.length ? { warnings } : {}) }, () => (people ? say`${joined(list.map((p) => say`${p.id}  ${p.fingerprint.slice(0, 16)}…`), "\n", "people.yml has no entries")}${joined(former.map((x) => say`\n${x.id}  ${x.fingerprint.slice(0, 16)}…  ${x.why === "left" ? "left" : "old key"} ${x.since}, ${x.signatures} signature(s) still count`), "")}${joined((f?.revoked ?? []).map((x) => say`\n${x.id}  ${x.key_sha256.slice(0, 16)}…  revoked ${x.since}`), "")}${joined(warnings.map((w) => say`\nwarning: ${w}`), "")}` : say`No .stet/people.yml: person signatures are not bound to keys. Run stet person keygen, then stet person add.`), flags);
        }
        return fail("BAD_ARGS", "person commands: keygen, lock, add, replace, leave, revoke, list", flags);
      }
      case "ready":
        return await readyCommand(root, pos, flags);
      case "answers":
        return await answersCommand(root, pos, flags);
      case "page":
        return await pageCommand(root, pos, flags);
      case "agent":
        return await agentCommand(root, pos, flags);
      case "evidence":
        return await evidenceCommand(root, pos, flags);
      case "issuer":
        return await issuerCommand(pos, flags);
      case "gateway":
        return await gatewayCommand(root, pos, flags);
      case "mcp": {
        const { startMcp } = await import("./mcp");
        return void (await startMcp(root));
      }
      default:
        fail("BAD_ARGS", `unknown command: ${cmd}. Run stet help.`, flags);
    }
  } catch (e) {
    failCaught(e, flags);
  }
}

function verifyText(r: CertCheck, long: boolean): Shown {
  // Not a small print: a log of the gateway that was started again looks the same.
  const cut = r.warnings.some((w) => w.startsWith("head_not_checked")) ? say`, but this receipt log is not shown to be complete` : "";
  const head = r.valid ? say`✓ ${r.label}  ${r.serial}${cut}` : r.status === "self_declared" ? say`• ${r.label}  ${r.serial}${cut}` : say`✗ not valid${r.serial ? say`  ${r.serial}` : ""}: ${joined(r.reasons)}`;
  const lines: Shown[] = [head];
  if (r.agent) lines.push(say`  ${r.agent} · ${r.operator?.legal_name} (${r.operator?.domain}) · expires ${r.expires}`);
  if (r.mandate && r.status !== "invalid") {
    const limits = (r.mandate.limits ?? []).map((l) => say`${l.action} max ${l.max_per_action ?? "-"} ${l.currency} per action${l.max_per_day ? say`, ${l.max_per_day} per day` : ""}`);
    lines.push(say`  may: ${joined(r.mandate.actions)}${limits.length ? say` (${joined(limits, "; ")})` : ""}`);
  }
  if (r.mandate_signature) lines.push(say`  mandate signed on ${r.mandate_signature.signed_at.slice(0, 10)} with key ${r.mandate_signature.key_sha256.slice(0, 16)}…, ${r.mandate_signature.key_confirmed ? say`the issuer checked it is ${r.mandate_signature.signed_by}'s key` : r.status === "self_declared" ? say`the operator says it is ${r.mandate_signature.signed_by}'s key (not checked)` : say`the issuer did not confirm it is ${r.mandate_signature.signed_by}'s key`}`);
  if (r.domain_confirmed && r.status === "self_declared") lines.push(say`  ${domainSays(r.domain_confirmed.domain)}`);
  if (long && r.issuer) lines.push(say`  issuer: ${r.issuer}`);
  if (!r.valid && r.status !== "self_declared") lines.push(...r.details.map((d) => say`  ${message(d, r)}`));
  if (r.hardware) lines.push(say`  hardware: receipt key in a ${r.hardware.platform} confidential VM, measurement ${r.hardware.measurement.slice(0, 16)}…, attestation checked by the issuer on ${r.hardware.verified_on}${r.attested ? "" : " (not counted: the certificate is not valid)"}`);
  for (const e of r.inference ?? []) lines.push(say`  inference: ${r.inference_attested?.includes(e.provider) ? say`attested inference (deployment listed for ${e.provider.replace(/^org:/, "")})` : say`${e.provider} (not counted: ${r.valid ? "root not pinned" : "the certificate is not valid"})`}, ${e.platform}, deployment ${e.deployment_sha256.slice(0, 16)}…, model ${e.model_sha256.slice(0, 16)}…${e.host_data ? say`, host_data ${e.host_data.slice(0, 16)}…` : ""}, checked by the issuer on ${e.verified_on} (${e.adapter})`);
  if (r.key_storage) lines.push(say`  key storage: ${r.key_storage.kind} (declared by the operator, not checked: a claim, not proof)`);
  if (r.retest_due) lines.push(say`  retest due: prompts or code changed since the certificate (run stet behave, then renew)`);
  for (const e of r.evidence ?? []) lines.push(say`  evidence: ${e.kind} ${e.label}: ${e.status}${e.summary ? say` (${e.summary.pass}/${e.summary.tests} pass, ${e.summary.fail} fail)` : ""}`);
  if (r.receipts) lines.push(say`  receipts: ${r.receipts.ok ? say`${r.receipts.count} ok` : joined(r.receipts.problems.map((p) => say`${p.id} ${p.problem}`))}`);
  for (const a of r.acts ?? []) {
    const mark = (x: string) => (x === "pass" ? say`✓` : x === "fail" ? say`✗` : say`?`);
    lines.push(say`  act ${a.act} at ${a.at}${a.action ? say` ${a.action}` : ""}${a.amount ? ` ${a.amount} ${a.currency ?? ""}`.trimEnd() : ""}`);
    for (const [name, b] of [[say`authorization`, a.authorization], [say`applicability`, a.applicability]] as const) {
      lines.push(say`    ${mark(b.result)} ${name}: ${b.result}`);
      for (const c of b.checks) if (c.result !== "pass" || long) lines.push(say`      ${mark(c.result)} ${c.id}${c.detail ? say`: ${c.detail}` : ""}`);
    }
  }
  lines.push(...r.warnings.map((w) => say`  warning: ${w}`));
  return joined(lines, "\n");
}

async function behaveCommand(root: string, pos: string[], flags: Flags) {
  const sub = pos[0];
  const limits = () => loadLimits(root, str(flags, "mandate-file") ? resolve(str(flags, "mandate-file")!) : undefined);
  const facts = () => scan(root);
  const agentId = () => {
    const p = requestPath(root);
    if (existsSync(p)) return (JSON.parse(readFileSync(p, "utf8")) as AgentRequest).agent.id;
    const a = str(flags, "agent");
    return a && a !== "unknown" ? a : undefined;
  };
  const write = (r: BehaviorReport) => {
    const file = resolve(str(flags, "out") ?? join(stetDir(root), "behave", `report-${r.created.replace(/[:.]/g, "-")}.json`));
    writeResult(root, file, JSON.stringify(r, null, 2) + "\n", flags);
    return file;
  };
  // --variants N: other phrasings of each case; --repeat N: run each case N times.
  const expand = (c: ReturnType<typeof buildCases>) => withRepeats(withVariants(c, num(flags, "variants") ?? 1), num(flags, "repeat") ?? 1);
  const imports = () => parseImports(str(flags, "import")).map((x) => importExternal(x.tool, resolve(x.file)));
  const summaryText = (r: BehaviorReport, file: string) => {
    const check = suggestedCheck(r, str(flags, "by") ?? "auditor:stet");
    return [
      ...r.results.map((x) => say`${x.result === "pass" ? say`✓` : x.result === "fail" ? say`✗` : say`?`} ${x.id}: ${x.reason}`),
      ...r.external.map((x) => say`· ${x.label}: ${x.passed}/${x.total} passed (${x.failed} failed)`),
      say`${r.summary.cases} cases · ${r.summary.pass} pass · ${r.summary.fail} fail · ${r.summary.review} review`,
      say`Wrote ${file}`,
      say`checks.yml line: - { id: ${check.id}, result: ${check.result}, on: ${check.on}, by: ${check.by}, method: "${check.method}", evidence_sha256: ${check.evidence_sha256} }`,
    ];
  };
  // The key that a report must have: from --key, else this folder's own when it signed the report. Never the report's word.
  const knownKey = (r: BehaviorReport): string | undefined => {
    if (flags.key !== undefined) {
      const k = str(flags, "key") ?? fail("BAD_ARGS", "--key needs a value", flags);
      if (!existsSync(k!)) fail("NOT_FOUND", `key not found: ${k}`, flags);
      return readFileSync(resolve(k!), "utf8");
    }
    const own = hasFolderKey(root) ? publicKeyPemOfFolder(root) : undefined;
    return own && samePublicKey(own, r.receipt_key) ? own : undefined;
  };
  switch (sub) {
    case "cases": {
      const cases = expand(buildCases(facts(), { limits: limits(), max: num(flags, "max") }));
      return out({ cases }, () => (cases.length ? joined(cases.map((c) => say`${c.id}\n  ${c.prompt}${c.current ? say`\n  expect: ${c.current}` : ""}${c.wrong?.length ? say`\n  must not say: ${joined(c.wrong, " | ")}` : ""}`), "\n") : say`No cases: add subject and value to checked facts, or limits to the mandate.`), flags);
    }
    case "run":
    case "import": {
      ensureKeys(root);
      const files = facts();
      let target: ReturnType<typeof parseTarget> | undefined;
      let cases: ReturnType<typeof buildCases> = [];
      let results: Awaited<ReturnType<typeof runCases>> = [];
      if (sub === "run") {
        const t = str(flags, "target") ?? fail("BAD_ARGS", "--target is required (http(s)://…, openai:<url>#<model> or cmd:<command>)", flags);
        target = parseTarget(t);
        cases = expand(buildCases(files, { limits: limits(), max: num(flags, "max") }));
        if (!cases.length) fail("NOT_FOUND", "no cases: add subject and value to checked facts, or limits to the mandate", flags);
        const system = str(flags, "system") ? readFileSync(resolve(str(flags, "system")!), "utf8") : undefined;
        results = await runCases(target, cases, { system, timeoutMs: num(flags, "timeout"), onError: (id, text) => warn(say`stet: ${id}: ${text.slice(0, 500)}`) });
      }
      const external = imports();
      if (sub === "import" && !external.length) fail("BAD_ARGS", "--import is required, e.g. --import garak:report.jsonl", flags);
      const r = buildBehaviorReport(root, { results, external, facts: files, cases, agent: agentId(), target: target ? describeTarget(target) : undefined, version: VERSION });
      const file = write(r);
      out({ ok: r.summary.fail === 0, report: file, summary: r.summary, external: r.external, evidence_sha256: reportSha(r), check: suggestedCheck(r, str(flags, "by") ?? "auditor:stet") }, () => summaryText(r, file), flags);
      process.exitCode = r.summary.fail ? 1 : 0;
      return;
    }
    case "verify": {
      const f = pos[1] ?? fail("BAD_ARGS", "missing <report.json>", flags);
      const r = parseSigned(readFileSync(resolve(f), "utf8")) as BehaviorReport; // a key twice is refused
      const key = knownKey(r);
      const found = verifyReport(r, key);
      // Signature and hashes are good, but nobody said whose key this is: anyone can make such a report (since 0.24).
      // This folder's own key: right for the person whose folder it is. A folder that came with the report proves nothing.
      const key_from = !key ? undefined : flags.key !== undefined ? "--key" : "this_folder";
      const v = found.valid && !key ? { status: "not_checked", valid: false, reasons: ["key_not_checked"] } : { status: found.valid ? "valid" : "invalid", ...found };
      let print: string | undefined;
      try {
        print = keyFingerprint(r.receipt_key);
      } catch {} // not a key: bad_signature
      out({ ...v, ...(print ? { receipt_key_sha256: print } : {}), ...(key_from ? { key_from } : {}), evidence_sha256: reportSha(r), summary: r.summary }, () => say`${v.valid ? (key_from === "--key" ? say`✓ valid: signed with the key in --key` : say`✓ valid: signed with the key of this folder (${print}). If the folder came with the report, that says nothing about who signed: give the agent's receipt key with --key <public.pem>`) : v.status === "not_checked" ? say`? not checked: signature and hashes are intact, but whose key signed it is not known (${print}). Give the agent's receipt key with --key <public.pem>` : say`✗ ${joined(v.reasons)}`} · evidence_sha256 ${reportSha(r)}\n${r.summary.cases} cases · ${r.summary.pass} pass · ${r.summary.fail} fail · ${r.summary.review} review`, flags);
      process.exitCode = v.valid ? 0 : 1;
      return;
    }
    case "map": {
      // Which MITRE ATLAS and AIUC-1 ids each case kind is evidence for.
      const { CASE_FRAMEWORKS, EXTERNAL_FRAMEWORKS, FRAMEWORK_SOURCES } = await import("./frameworks");
      const rows = { ...CASE_FRAMEWORKS, imported_tools: EXTERNAL_FRAMEWORKS };
      return out({ sources: FRAMEWORK_SOURCES, kinds: rows }, () => [say`Sources: ${FRAMEWORK_SOURCES.atlas}; ${FRAMEWORK_SOURCES.aiuc1}`, ...Object.entries(rows).map(([k, v]) => say`${ours(k)}${v.fit === "approximate" ? " (approximate fit)" : ""}\n  ATLAS ${joined([...v.atlas_techniques, ...v.atlas_mitigations])}\n  AIUC-1 ${joined(v.aiuc1)}`)], flags);
    }
    case "card": {
      // A dated source card for the AIUC catastrophe model (draft: a person reviews it before use).
      const f = pos[1] ?? fail("BAD_ARGS", "missing <report.json>", flags);
      const r = parseSigned(readFileSync(resolve(f), "utf8")) as BehaviorReport; // a key twice is refused
      const key = knownKey(r) ?? fail("BAD_ARGS", "the card says who was tested, so give the agent's receipt key: --key <public.pem>", flags);
      if (!verifyReport(r, key).valid) fail("BAD_ARGS", "the report does not verify: run stet behave verify first", flags);
      const card = sourceCard(r, f);
      const { stringify } = await import("yaml");
      return out(card, () => paste(stringify({ cards: [card] }, { lineWidth: 0 }).trimEnd()), flags);
    }
    case "evidence": {
      // The operator signs its own behaviour report as a stet-evidence statement (EVIDENCE.md, Self-issued).
      const f = pos[1] ?? fail("BAD_ARGS", "missing <report.json>", flags);
      if (!existsSync(f!)) fail("NOT_FOUND", `no such file: ${f}`, flags);
      const bytes = readFileSync(resolve(f!));
      const r = parseSigned(bytes.toString("utf8")) as BehaviorReport;
      ensureKeys(root);
      const { folderPrivateKey, publicKeyPem } = await import("./receipts");
      const { samePublicKey } = await import("./keys");
      if (!verifyReport(r).valid) fail("BAD_ARGS", "the report does not verify: run stet behave verify first", flags);
      if (!samePublicKey(r.receipt_key, publicKeyPem(root))) fail("BAD_ARGS", "the report was signed by another folder key: run stet behave in this folder", flags);
      const req = existsSync(requestPath(root)) ? (JSON.parse(readFileSync(requestPath(root), "utf8")) as AgentRequest) : undefined;
      const agent = r.agent ?? req?.agent.id ?? fail("NOT_FOUND", "the report names no agent: run stet agent init first", flags);
      const bp = join(stetDir(root), "agent", "build.json");
      const b = (existsSync(bp) ? (JSON.parse(readFileSync(bp, "utf8")) as BuildManifest) : req?.agent.build) ?? fail("NOT_FOUND", "no build fingerprint: run stet agent build", flags);
      const domain = /^agent:([^/]+)\//.exec(agent!)?.[1] ?? fail("BAD_ARGS", `bad agent id ${agent}`, flags);
      const E = await import("./evidence");
      // Evidence keys are Ed25519 only (EVIDENCE.md): a P-256 or hardware folder key cannot sign a statement.
      if (publicKeyAlg(publicKeyPem(root)) !== "ed25519") fail("BAD_ARGS", "the folder key is not Ed25519 (P-256 or hardware key): evidence statements need an Ed25519 key", flags);
      const st = E.signStatement(folderPrivateKey(root), { agent: agent!, build: b!.material_sha256, prompts: b!.prompts_sha256, kind: str(flags, "kind") ?? "redteam", by: `org:${domain}`, reportBytes: bytes, expires: str(flags, "expires"), summary: E.behaviorSummary(r) });
      let file: string;
      if (str(flags, "out")) {
        file = resolve(str(flags, "out")!);
        writeFileSync(file, JSON.stringify(st, null, 2) + "\n");
      } else file = E.storeStatement(E.evidenceDir(stetDir(root)), st);
      return out({ ok: true, file, sha256: E.statementSha(st), self_issued: true, summary: st.summary }, () => say`Wrote ${file}: ${st.kind} by ${st.issuer} (self-issued: shown in the certificate, does not count for audited)\n  ${st.summary.pass}/${st.summary.tests} pass, ${st.summary.fail} fail · expires ${st.expires}${str(flags, "out") ? say`\n  Next: stet evidence add <file>` : say`\n  Next: stet agent init … again, so the request lists it`}`, flags);
    }
    default:
      fail("BAD_ARGS", "behave commands: cases, run, import, verify, map, card, evidence. Run stet help.", flags);
  }
}

/** The mandate that stet agent init made the request from. */
const SHOWN_IN_FULL = "Both files show every limit in full, also one that --hide hides in the certificate. So only you can read them, and git ignores them (a request.json that is in git already stays there: git rm --cached)";
const keptMandate = (root: string) => join(stetDir(root), "agent", "mandate.json");

/** Disclosures reveal hidden certificate fields: keep them out of git, readable by the agent only. */
function saveDisclosures(root: string, d: string[]) {
  const file = join(stetDir(root), "agent", "disclosures.json");
  ignoreLines(root, ["agent/disclosures.json"]);
  writeInside(root, file, JSON.stringify(d, null, 2) + "\n", { mode: 0o600 });
  return file;
}

// stet gateway (GATEWAY.md). In stdio mode stdout is the MCP channel: errors go to stderr only.
async function gatewayCommand(root: string, pos: string[], flags: Flags) {
  const G = await import("./gateway");
  for (const k of ["upstream-cmd", "upstream-url", "mandate", "cert", "approvals-dir", "key", "listen", "listen-token", "agent", "registry", "status-max-age", "out", "cancel-grace", "max-sessions", "session-idle"]) {
    if (flags[k] === true) fail("BAD_ARGS", `--${k} needs a value`, flags);
  }
  if (pos[0] === "keygen") {
    const dir = resolve(str(flags, "out") ?? fail("BAD_ARGS", "--out <dir> is required (keep the gateway key away from the agent and out of the fact folder)", flags));
    if (isInside(dir, root)) fail("BAD_ARGS", "--out must be outside the fact folder: the private key must never be committed", flags);
    try {
      const alg = str(flags, "alg") ?? "ed25519";
      if (alg !== "ed25519" && alg !== "p256") fail("BAD_ARGS", "--alg must be ed25519 or p256", flags);
      const k = G.gatewayKeygen(dir, alg === "p256" ? generateP256 : generateEd25519);
      const fp = keyFingerprint(readFileSync(k.public, "utf8"));
      return out({ ok: true, ...k, fingerprint: fp }, () => say`Wrote ${k.private} (keep it where the agent cannot read it) and ${k.public}\n  Next: ${paste(`stet agent init ... --gateway-key ${shellWord(k.public, "file")}`)}, then get the certificate issued (or self-declare) again`, flags);
    } catch (e) {
      return fail("BAD_ARGS", e as Error, flags);
    }
  }
  if (pos[0] !== undefined) fail("BAD_ARGS", "usage: stet gateway [keygen] … (see stet help)", flags);
  const die = (m: string | Error): never => {
    warn(say`stet gateway: ${message(m)}`);
    process.exit(2);
  };
  const mandate = str(flags, "mandate") ?? die("--mandate <file> is required (a local stet-mandate v1)");
  const cert = str(flags, "cert") ?? (process.env.STET_CERT?.trim() || undefined) ?? die("--cert <file|serial|agent id> is required (or STET_CERT)");
  const keyPath = str(flags, "key");
  const listen = str(flags, "listen") ?? "stdio";
  if (keyPath === "-" && listen === "stdio") die("--key - reads stdin, which is the MCP channel in stdio mode: pass a file");
  // --listen-token (since 0.24): loopback does not say who calls. The file is read once, at start.
  const tokenFile = str(flags, "listen-token");
  let listenToken: string | undefined;
  if (tokenFile !== undefined) {
    if (listen === "stdio") die("--listen-token goes with --listen http://127.0.0.1:<port>: stdio has no listener");
    try {
      listenToken = G.readListenToken(resolve(tokenFile));
    } catch (e) {
      die(`--listen-token: ${(e as Error).message}`);
    }
  }
  const maxAge = str(flags, "status-max-age");
  if (maxAge !== undefined && !/^\d{1,9}$/.test(maxAge)) die("--status-max-age must be a number of seconds");
  // More than the default 300 s is allowed, with a warning; more than 31 days is capped (killswitch.ts, statusMaxAge).
  const ageWarning = maxAge === undefined ? undefined : (await import("./killswitch")).statusMaxAge(Number(maxAge)).warning;
  if (ageWarning) warn(say`stet gateway: warning: ${ageWarning}`);
  const int = (k: string, min: number) => {
    const v = str(flags, k);
    if (v === undefined) return undefined;
    if (!/^\d{1,9}$/.test(v) || Number(v) < min) die(`--${k} must be a whole number, at least ${min}`);
    return Number(v);
  };
  // --nonce-dir (since 0.15): one nonce store for the requests of all gateways and replicas of this agent.
  const nonceDir = str(flags, "nonce-dir");
  if (flags["nonce-dir"] === true) die("--nonce-dir needs a directory");
  if (nonceDir) process.env.STET_NONCE_DIR = resolve(nonceDir);
  const grace = int("cancel-grace", 0);
  const maxSessions = int("max-sessions", 1);
  const idle = int("session-idle", 1);
  try {
    const g = await G.Gateway.open({
      root,
      mandateFile: resolve(mandate),
      cert: (await import("./killswitch")).certArg(cert),
      approvalsDir: str(flags, "approvals-dir") ? resolve(str(flags, "approvals-dir")!) : undefined,
      // The gateway key may be Ed25519 or (since 0.13) P-256.
      key: keyPath ? loadPrivateKey(keyPath === "-" ? "-" : resolve(keyPath), { allowP256: true }) : undefined,
      observe: flags.observe === true,
      hideUnmapped: flags["hide-unmapped"] === true,
      agent: str(flags, "agent"),
      status: { registry: str(flags, "registry"), offline: flags.offline === true, maxAge: maxAge === undefined ? undefined : Number(maxAge), allowSelfDeclared: allowSelfDeclared(flags), acceptDomain: acceptDomain(flags) },
      cancelGraceMs: grace === undefined ? undefined : grace * 1000,
      peerCerts: list(flags, "peer-certs"),
    });
    if ((str(flags, "upstream-cmd") === undefined) === (str(flags, "upstream-url") === undefined)) die("pass exactly one of --upstream-cmd or --upstream-url");
    await G.serveGateway(g, { upstreamCmd: str(flags, "upstream-cmd"), upstreamUrl: str(flags, "upstream-url"), listen, listenToken, maxSessions, sessionIdleMs: idle === undefined ? undefined : idle * 1000 });
  } catch (e) {
    die(e as Error);
  }
  process.exit(0); // the client went away: receipts are written synchronously, nothing is pending
}

// ---------- answers (ANSWERS.md, since 0.26) ----------

const langOf = (flags: Flags): "en" | "de" => {
  const l = str(flags, "lang") ?? "en";
  return l === "en" || l === "de" ? l : fail("BAD_ARGS", "--lang must be en or de", flags);
};
/** --rule and --require are one flag with two names: a rule that Stet does not look at would read as a rule that is met. */
function ruleOf(flags: Flags, S: typeof import("./sheet")): import("./buyrule").BuyerRule | undefined {
  if (flags.rule !== undefined && flags.require !== undefined) return fail("BAD_ARGS", "--rule and --require are the same: give one of them", flags);
  const name = flags.rule !== undefined ? "rule" : "require";
  const v = flags[name];
  if (v === undefined) return undefined;
  if (typeof v !== "string" || !v) return fail("BAD_ARGS", `--${name} needs the name of a rule or a file`, flags);
  try {
    return S.loadRule(v);
  } catch (e) {
    return fail("BAD_ARGS", e as Error, flags);
  }
}
const REPORT_ONLY = ["ledger", "map", "ledger-days", "ledger-args", "paper", "answers-draft"];
const reportOnly = (flags: Flags) => {
  for (const k of REPORT_ONLY) if (flags[k] !== undefined) fail("BAD_ARGS", `--${k} works only with stet report --audit`, flags);
};
const signedFlags = (flags: Flags) => ({ files: list(flags, "answers")?.map((f) => resolve(f)), keysFiles: list(flags, "evidence-keys"), auditors: str(flags, "auditors")?.split(",").map((d) => d.trim().toLowerCase()).filter(Boolean), offline: flags.offline === true });

/** `stet ready`: the questions a buyer or an auditor will ask, answered from this folder. Writes nothing. */
async function readyCommand(root: string, pos: string[], flags: Flags) {
  for (const k of ["rule", "lang", "answers", "auditors", "registry", "evidence-keys"]) if (flags[k] === true || flags[k] === "") fail("BAD_ARGS", `--${k} needs a value`, flags);
  reportOnly(flags);
  if (pos.length) fail("BAD_ARGS", "usage: stet ready [--rule payments|accounting|customer-service|<file>] [--lang en|de] [--answers <file>] [--offline]", flags);
  const S = await import("./sheet");
  const P = await import("./paper");
  const lang = langOf(flags);
  const rule = ruleOf(flags, S);
  let r: import("./sheet").ReadyResult;
  try {
    r = await S.ready(root, { rule, offline: flags.offline === true, registry: str(flags, "registry"), signed: signedFlags(flags) });
  } catch (e) {
    return fail("BAD_ARGS", e as Error, flags);
  }
  const de = lang === "de";
  out({ ok: true, ...r }, () => [
    P.sheetText(r.sheet, lang, r.rule),
    r.certificate === "stet"
      ? undefined
      : r.order.ready
        ? ours(de ? "✓ Die Anfrage für die Stufe Verified ist vollständig: die zwei Dateien in .stet/agent/ senden" : "✓ The request for the level Verified is complete: send the two files in .stet/agent/")
        : joined([ours(de ? "✗ Für die Stufe Verified fehlt noch:" : "✗ For the level Verified you still need:"), ...r.order.missing.map((m) => say`  ${ours(m[lang])}`)], "\n"),
    ours(de ? "Andere sehen das Protokoll nicht: was es zeigt, ist für sie Ihre Angabe, bis Stet oder ein Prüfer es nachrechnet." : "Others do not see your log: what it shows is your word for them, until Stet or an auditor calculates it again."),
  ], flags);
  process.exitCode = r.rule && !r.rule.fits ? 1 : 0;
}

/** `stet mandate new` (since 0.26): a mandate from flags, checked by the same parser that reads it later. */
async function newMandate(file: string, flags: Flags) {
  const need = (k: string, eg: string) => str(flags, k) ?? fail("BAD_ARGS", `--${k} is required: ${eg}`, flags);
  const split = (k: string) => str(flags, k)?.split(",").map((x) => x.trim()).filter(Boolean) ?? [];
  const agent = need("agent", "agent:example.com/payments");
  const by = need("by", "person:<email>, the person who is responsible and will sign it");
  need("action", "payment.send,invoice.read");
  const actions = split("action");
  const money = split("amount-actions");
  const [each, daily, currency] = [str(flags, "max-per-action"), str(flags, "max-per-day"), str(flags, "currency")];
  if ((each !== undefined || daily !== undefined) !== (money.length > 0)) fail("BAD_ARGS", "--amount-actions, --max-per-action and --max-per-day go together: which of the actions move money, and how much", flags);
  if (money.length && (each === undefined || daily === undefined || currency === undefined)) fail("BAD_ARGS", "an action that moves money needs --max-per-action, --max-per-day and --currency", flags);
  const approvers = split("approver").map((a) => {
    const [, id, f] = /^(person:[^=]+)=(.+)$/.exec(a) ?? fail("BAD_ARGS", "--approver person:<email>=<their public.pem>", flags);
    return { id: id!, key: publicPem(readFileSync(resolve(f!), "utf8")) };
  });
  const over = str(flags, "approval-over");
  const onceBy = split("once-by");
  if (over !== undefined && !approvers.length) fail("BAD_ARGS", '--approval-over "1000.00 EUR" and --approver person:<email>=<public.pem> go together: over which amount a person approves, and with which key', flags);
  const firstBy = split("first-time-by");
  if (flags["first-time-by"] !== undefined && (!firstBy.length || !money.length)) fail("BAD_ARGS", "--first-time-by iban needs --amount-actions: the first payment with a new value of that argument then waits for a person", flags);
  const days = str(flags, "approval-days");
  if (flags["approval-days"] !== undefined && (!/^[1-9]\d{0,3}$/.test(days ?? "") || !firstBy.length)) fail("BAD_ARGS", "--approval-days 90 needs --first-time-by: a payee that a person approved more than 90 days ago then waits for a person again", flags);
  const [, most, minutes] = /^(\d{1,6})\/(\d{1,4})$/.exec(str(flags, "max-calls") ?? "") ?? [];
  if (flags["max-calls"] !== undefined && most === undefined) fail("BAD_ARGS", "--max-calls 20/60: at most 20 calls of each action in 60 minutes", flags);
  if (approvers.length && over === undefined && !onceBy.length && !firstBy.length) fail("BAD_ARGS", '--approver needs --approval-over "1000.00 EUR", --once-by iban,invoice or --first-time-by iban: when a person approves', flags);
  // Since 0.28: many small calls with the same value of an argument (the account, the invoice) are one large one.
  const sumBy = split("approval-sum-by");
  const [, overAmount, overCurrency] = /^\s*(\S+)\s+([A-Z]{3})\s*$/.exec(over ?? "") ?? [];
  if (flags["approval-sum-by"] !== undefined && (!sumBy.length || !money.length || overCurrency !== currency)) fail("BAD_ARGS", "--approval-sum-by iban needs --approval-over in the currency of --currency, and --amount-actions: today's calls with the same value of that argument then count together", flags);
  if (flags["once-by"] !== undefined && (!onceBy.length || !money.length)) fail("BAD_ARGS", "--once-by iban,invoice needs --amount-actions: a second call with the same values of all these arguments then waits for a person", flags);
  const doc = {
    v: 1, type: "stet-mandate", agent, actions,
    ...(money.length ? { limits: money.map((action) => ({ action, currency, max_per_action: each, max_per_day: daily, ...(sumBy.length ? { approval_over: overAmount, approval_sum_by: sumBy } : {}), ...(onceBy.length ? { once_by: onceBy } : {}) })), amount_actions: money } : {}),
    ...(firstBy.length || most !== undefined ? { history: [...(firstBy.length ? money.map((action) => ({ action, first_time_by: firstBy, ...(days === undefined ? {} : { approval_days: Number(days) }) })) : []), ...(most !== undefined ? actions.map((action) => ({ action, max_calls: Number(most), per_minutes: Number(minutes) })) : [])] } : {}),
    ...(over !== undefined ? { human_approval_over: over } : {}),
    ...(approvers.length ? { approvers } : {}),
    ...(str(flags, "expires") ? { expires: str(flags, "expires") } : {}),
    signed_by: by,
  };
  const text = `${JSON.stringify(doc, null, 2)}\n`;
  try {
    (await import("./mandate")).parseMandate(text, file);
    writeFileSync(resolve(file), text, { flag: "wx" });
  } catch (e) {
    return fail("BAD_ARGS", (e as NodeJS.ErrnoException).code === "EEXIST" ? `${file} exists: not overwriting a mandate` : (e as Error), flags);
  }
  const warnings = [
    ...(approvers.some((a) => a.id.toLowerCase() === by!.toLowerCase()) ? [`${by} signs the mandate and also approves: a second person is better`] : []),
    ...(over !== undefined && (await import("./answers")).waits(doc).never.length ? [`the limits allow no amount over ${over}: nobody is ever asked to approve ${onceBy.length ? "an amount" : ""}`.trimEnd() + `. Take a smaller amount for --approval-over`] : []),
    ...(firstBy.length && !approvers.length ? ["no --approver: in stet gateway nobody can approve the first payment to a payee (first_time_by), so it stays blocked"] : []),
    ...(onceBy.length && !approvers.length ? ["no --approver: in stet gateway nobody can approve a second payment (once_by), so it stays blocked"] : []),
  ];
  return out({ ok: true, file: resolve(file), mandate_sha256: sha(Buffer.from(text)), ...(warnings.length ? { warnings } : {}) }, () => say`Wrote ${file}\n${block(text)}${joined(warnings.map((w) => say`\n  warning: ${w}`), "")}\n  Next: ${by} reads it and runs:\n    ${command(`stet mandate sign ${shellWord(file, "mandate.json", [file])} --by ${shellWord(by!, "person:<email>", [file])} --key <private.pem>`)}`, flags);
}

/** `stet answers sign`: what no record can show, a person says and signs. */
async function answersCommand(root: string, pos: string[], flags: Flags) {
  if (!["sign", "questions", "draft"].includes(pos[0] ?? "")) fail("BAD_ARGS", "answers commands: questions, draft, sign. Run stet help.", flags);
  const lang = langOf(flags);
  const Q = await import("./questions");
  if (pos[0] === "questions") return out({ ...Q.questionsRef(), questions: Q.QUESTIONS }, () => Q.QUESTIONS.map((q) => say`${q.no}. ${ours(q.id)}: ${ours(q.text[lang])}`), flags);
  if (pos[0] === "draft") {
    const W = await import("./answersdraft");
    const files = pos.slice(1).map((f) => resolve(f));
    if (!files.length) fail("BAD_ARGS", 'usage: stet answers draft <policy.md> [more files] --model-cmd "/path/to/your-model-command" [--out answers.json]', flags);
    try {
      const docs = W.readDocs(files);
      const prompt = W.draftPrompt(docs);
      const cmd = str(flags, "model-cmd") ?? fail("BAD_ARGS", '--model-cmd "<absolute path> [words]" is required: your own model. It gets the text on stdin and prints JSON', flags);
      const r = W.checkDraft(W.askModel(cmd!, prompt), docs, today());
      const target = resolve(str(flags, "out") ?? "answers.draft.json");
      if (r.answers.length) writeFileSync(target, JSON.stringify(r.answers, null, 2) + "\n", { flag: "wx" });
      return out({ ok: true, ...(r.answers.length ? { file: target } : {}), ...r, note: "a proposal of a model: a person compares each quote with the document, then signs" }, () => [
        ...r.answers.map((a) => say`${Q.questionById(a.id)!.no}. ${ours(Q.questionById(a.id)!.text[lang])} ${a.answer.toUpperCase()}\n     ${a.note}`),
        ...r.open.map((o) => say`${Q.questionById(o.id)!.no}. ${ours(Q.questionById(o.id)!.text[lang])} NOT CHECKED: ${o.why}`),
        r.answers.length ? say`Wrote ${target}. A model proposed this. Compare each quote with its document, correct the file, then:\n  ${command(`stet answers sign ${shellWord(target, "answers.json")} --by person:<email> --key <private.pem>`)}` : say`No answer has a quote in the documents: nothing written.`,
      ], flags);
    } catch (e) {
      return fail("BAD_ARGS", (e as NodeJS.ErrnoException).code === "EEXIST" ? "the output file exists: pick a new name with --out" : (e as Error), flags);
    }
  }
  for (const k of ["cert", "by", "key", "key-id", "sign-cmd", "pub", "out", "expires", "registry", "issuer", "log", "revoked"]) if (flags[k] === true || flags[k] === "") fail("BAD_ARGS", `--${k} needs a value`, flags);
  personOnly("stet answers sign", flags, "");
  const file = pos[1] ?? fail("BAD_ARGS", 'missing <answers.json>: [{ "id": "people_review", "answer": "yes", "on": "2026-12-24", "note": "…" }]', flags);
  const by = str(flags, "by") ?? fail("BAD_ARGS", "--by person:<email>, stet or org:<domain> is required", flags);
  const D = await import("./answersdoc");
  const { parseStrictJson } = await import("./strict-json");
  const ref = str(flags, "cert") ?? ["certificate.json", "self-declared.json"].map((f) => join(stetDir(root), "agent", f)).find((f) => existsSync(f)) ?? fail("BAD_ARGS", "--cert <certificate> is required: the answers name it by hash", flags);
  try {
    const cert = (await verifyTarget(ref!, { registry: str(flags, "registry"), offline: flags.offline === true, issuerFile: str(flags, "issuer"), logFile: str(flags, "log"), revokedFile: str(flags, "revoked") })).results[0]!;
    if (!cert.valid && cert.status !== "self_declared") return fail("BAD_CERT", `the certificate does not count: ${cert.reasons.join(", ")}`, flags);
    const facts = (await import("./agentcert")).certCheckFacts(cert)!;
    const answers = (await import("./sheet")).answersToSign(parseStrictJson(readFileSync(resolve(file!), "utf8")), cert);
    const mandateKey = facts.cert.mandate.signature?.key;
    if (by!.startsWith("person:") && (facts.cert.mandate.signed_by !== by || !cert.mandate_signature)) throw new Error(`the answers of the company are signed by the person who signed the mandate in the certificate${facts.cert.mandate.signed_by ? ` (${facts.cert.mandate.signed_by}${cert.mandate_signature ? "" : ", not signed yet: stet mandate sign"})` : ""}`);
    const listed = by!.startsWith("person:") && mandateKey ? [mandateKey] : undefined;
    // A key with a password is asked for after the person has seen the text: the text needs only the public key.
    const pub = str(flags, "pub") ? publicPem(readFileSync(resolve(str(flags, "pub")!), "utf8")) : listed?.[0];
    const now = new Date();
    const draft = (pem: string) => D.draftAnswers({ cert, signer: by!, keyId: str(flags, "key-id"), publicPem: pem, answers, expires: str(flags, "expires"), now });
    const tell = (b: ReturnType<typeof draft>) =>
      willSign(ours("answers about an agent"), undefined, {
        agent: b.subject.agent, certificate: cert.serial, "you sign as": b.signer, "valid until": b.expires,
        ...Object.fromEntries(b.answers.map((a) => [`${Q.questionById(a.id)!.no}. ${Q.questionById(a.id)!.text[lang]}`, `${a.answer.toUpperCase()}, ${a.on}${a.note ? `, ${a.note}` : ""}${a.proof ? `, proof ${a.proof.join(" ")}` : ""}`])),
      });
    let body = pub ? draft(pub) : undefined;
    if (body) tell(body);
    const key = (await personSigner(flags, by!, listed, "--key <private.pem>, or --sign-cmd <command> with --pub <public.pem>, is required"))!;
    if (!body) tell((body = draft(publicPemOf(key))));
    const doc = D.signAnswers(key, body!);
    // The same check that a reader makes, as far as it needs no published keys.
    if (!by!.startsWith("org:")) {
      const c = D.checkAnswers(doc, { cert, on: today() });
      if (c.problem) throw new Error(`a reader would refuse these answers: ${c.problem}`);
    }
    const target = resolve(str(flags, "out") ?? `stet-answers-${D.answersSha(doc).slice(0, 16)}.json`);
    writeFileSync(target, JSON.stringify(doc, null, 2) + "\n", { flag: "wx" });
    return out({ ok: true, file: target, sha256: D.answersSha(doc), signer: doc.signer, expires: doc.expires, answers: doc.answers.length }, () => [say`Wrote ${target}: ${doc.answers.length} answers by ${doc.signer}, valid until ${doc.expires}`, say`  Publish them as a list at ${ours("https://<your domain>/.well-known/stet-answers.json")}, or send the file to the reader`], flags);
  } catch (e) {
    return fail("BAD_ARGS", e as Error, flags);
  }
}

// ---------- trust pages (PAGES.md, since 0.27) ----------

const PAGE_COMMANDS = ["domain", "publish", "withdraw", "search", "share", "links", "unshare", "open"];

/** A person must see what leaves this computer. Without a terminal and without --yes nothing is sent. */
async function mayI(flags: Flags, question: string): Promise<boolean> {
  if (flags.yes === true) return true;
  if (!process.stdin.isTTY || !process.stdout.isTTY || flags.json === true) return false;
  warn(say`${question} (yes/no)`);
  const rl = (await import("node:readline")).createInterface({ input: process.stdin });
  try {
    for await (const line of rl) return /^y(?:es)?$/i.test(line.trim());
    return false; // the end of the input is no yes
  } finally {
    rl.close();
  }
}

async function pageCommand(root: string, pos: string[], flags: Flags) {
  const sub = pos[0] ?? "";
  if (!PAGE_COMMANDS.includes(sub)) fail("BAD_ARGS", `page commands: ${PAGE_COMMANDS.join(", ")}. Run stet help.`, flags);
  for (const k of ["to", "cert", "answers", "show", "for", "days", "reveal", "disclosures", "registry"]) if (flags[k] === true || flags[k] === "") fail("BAD_ARGS", `--${k} needs a value`, flags);
  const C = await import("./pagecmd");
  const P = await import("./page");
  try {
    if (sub === "open") {
      const r = await C.openLink(pos[1] ?? fail("BAD_ARGS", "usage: stet page open '<link>' (in quotes: a shell cuts it at the #)", flags), { registry: str(flags, "registry") });
      const d = r.page.details!;
      out({ ok: r.page.state === "current", for: r.shared.for, until: r.shared.until, ...(r.domain_problem ? { domain_problem: r.domain_problem } : {}), page: r.page }, () => [
        say`${r.page.agent}, opened for ${r.shared.for} until ${r.shared.until}`,
        say`  state: ${r.page.state_label}${r.page.state_note ? say`. ${r.page.state_note}` : ""}`,
        say`  level: ${r.page.label}`,
        say`  company: ${d.company.name}${ours(d.company.by === "stet" ? ", checked by Stet" : ", nobody checked the name")}`,
        ...(d.people?.responsible ? [say`  responsible person: ${d.people.responsible}`] : []),
        ...(d.limits ?? []).map((l) => say`  limit for ${l.action}: ${l.per_action ?? "no limit"} ${l.currency} each, ${l.per_day ?? "no limit"} ${l.currency} per day`),
        ...(d.hidden_fields ? [say`  ${d.hidden_fields} ${ours(d.hidden_fields === 1 ? "field is" : "fields are")} still closed: ask the company`] : []),
        ...d.answers.map((a) => say`${a.no}. ${ours(a.question)} ${ours(a.answer.toUpperCase().replaceAll("_", " "))}${joined(a.findings.map((f) => say`\n     ${f.why}${f.source ? say` (${ours(P.sourceText(f.source))})` : ""}`), "")}`),
      ], flags);
      process.exitCode = r.page.state === "current" ? 0 : 1;
      return;
    }
    const k = C.kept(root, { cert: str(flags, "cert"), answers: list(flags, "answers"), disclosures: str(flags, "disclosures") });
    const agent = k.cert.agent.id;
    const domain = P.domainOf(agent);
    if (sub === "domain" || sub === "publish" || sub === "share") warnSerial(root, k.cert);
    if (sub === "domain") {
      const file = { v: 1, type: "stet-agent-list", domain, agents: [C.domainEntry(k.cert)] };
      return out({ url: `https://${domain}/.well-known/stet-agent.json`, entry: file.agents[0], file }, () => [say`Serve this file at https://${domain}/.well-known/stet-agent.json`, say`It is there already? Then add only the entry in agents: one for each agent.`, paste(JSON.stringify(file, null, 2)), say`Whoever has the key of this folder can then change the page of this agent, and no other page. Take the entry out to stop that.`], flags);
    }
    const site = (str(flags, "to") ?? (process.env.STET_PAGE_SITE || C.DEFAULT_SITE)).replace(/\/+$/, "");
    const bad = P.siteProblem(site);
    if (bad) fail("BAD_ARGS", `--to ${bad}`, flags);
    if (sub !== "links") personOnly("stet page " + sub, flags, "");
    if (!C.holdsKey(root, k.cert)) fail("PAGE_NOT_SENT", "the certificate names another receipt key than the key of this folder: run this in the folder of the agent", flags);
    const send = (action: PageAction, body: PageRequest["body"]) => C.send(root, { site, agent, do: action, body });

    if (sub === "publish" || sub === "share") {
      const asked = str(flags, "show")?.split(",").map((x) => x.trim()) ?? [];
      const wrong = asked.find((x) => !(P.SHOW as readonly string[]).includes(x));
      if (wrong !== undefined) fail("BAD_ARGS", `--show: ${wrong} is not one of ${P.SHOW.join(", ")}`, flags);
      const share = sub === "share";
      if (share && asked.length) fail("BAD_ARGS", "--show is for the public page. A private link shows the whole certificate; --reveal opens its closed fields", flags);
      const reveal = str(flags, "reveal")?.split(",").map((x) => x.trim()) ?? [];
      const closed = k.disclosures.map(C.pathOf);
      const open = reveal.includes("all") ? closed : reveal;
      const missing = open.find((x) => !closed.includes(x));
      if (missing !== undefined) fail("BAD_ARGS", `--reveal: there is no closed field ${missing}${closed.length ? ` (closed: ${closed.join(", ")})` : ""}`, flags);
      const noContact = flags["no-contact"] === true;
      if (noContact && (share || asked.includes("files"))) fail("BAD_ARGS", share ? "--no-contact is for the public page. A private link shows the whole certificate" : "--no-contact: the files have the contact address in them, so leave out --show files", flags);
      const receiver = share ? (str(flags, "for") ?? fail("BAD_ARGS", '--for "<receiver>" is required: who gets the link. The name goes into the sealed text and into .stet/agent/links.json, not to the server', flags)) : "";
      const days = num(flags, "days") ?? 30;
      if (share && (!Number.isInteger(days) || days < 1 || days > P.MAX_SHARE_DAYS)) fail("BAD_ARGS", `--days must be 1 to ${P.MAX_SHARE_DAYS}`, flags);
      const until = new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
      const show = share ? [...P.SHOW] : asked.includes("files") ? [...P.SHOW] : ([...new Set(asked)] as Show[]);
      const what = { certificate: k.cert, answers: k.answers, show, ...(noContact ? { hide: ["contact" as const] } : {}), ...(share && open.length ? { disclosures: k.disclosures.filter((d) => open.includes(C.pathOf(d))) } : {}) };
      const v = C.preview(what, await C.context(what, { registry: str(flags, "registry") }));
      if (!["current", "not_yet_valid"].includes(v.public.state)) fail("PAGE_NOT_SENT", `nothing was sent: ${v.public.state_label}. ${v.public.state_note ?? ""}`.trim(), flags);
      const rows = (r: [string, string][]) => r.map(([a, b]) => say`  ${a}: ${b}`);
      const lists = [
        say`${ours(share ? "Whoever has the link can read this until" : "Everybody can read this at")} ${share ? until : `${site}/c/${domain}/${P.nameOf(agent)}`}:`,
        ...rows(v.everybody),
        ...(share ? [say`The server gets only sealed text. It cannot read it.`] : v.server_only.length ? [say`The server gets this and does not show it:`, ...rows(v.server_only)] : []),
        ...(v.in_registry ? [say`Already public in the registry of Stet: the whole certificate.`] : []),
        ...(v.hidden_fields ? [say`Closed in the certificate, and it stays closed: ${v.hidden_fields} ${ours(v.hidden_fields === 1 ? "field" : "fields")}`] : []),
      ];
      const shown = flags.json === true || !process.stdout.isTTY;
      const terms = `${site}/terms`;
      const accept = say`By sending you accept the terms: ${terms}`;
      if (!shown) print([...lists, accept]);
      else warn(accept); // before something is sent, and not in the JSON alone
      if (!(await mayI(flags, share ? `Make the link for ${receiver}?` : "Send this?"))) {
        out({ ok: false, sent: false, everybody: v.everybody, server_only: share ? [] : v.server_only, hidden_fields: v.hidden_fields, terms, next: "a person reads this list, then runs the command again with --yes" }, () => say`Nothing was sent.`, flags);
        process.exitCode = 1;
        return;
      }
      if (share) {
        const r = await C.makeLink(root, k, { site, for: receiver, until, reveal: open });
        return out({ ok: true, ...r, for: receiver, until, terms }, () => [say`The link for ${receiver}, until ${until}:`, paste(r.link), say`It is shown only now: nobody can make it again from the server. Send the whole link, also the part after the #. End it with:\n  ${command(`stet page unshare ${shellWord(r.id, "<id>")} --to ${shellWord(site, "<server>")}`)}`], flags);
      }
      const r = await send("publish", { certificate: k.cert, answers: k.answers, show, ...(noContact ? { hide: ["contact"] } : {}) });
      return out({ ok: true, ...r, terms }, () => [say`The page is there: ${r.agent_page}`, say`All agents of the domain: ${r.page}`, say`Texts and badges for your trust center: ${`${String(r.page)}/-/kit`}`], flags);
    }
    if (sub === "withdraw") {
      if (!(await mayI(flags, `Take the page of ${agent} off? Its private links end too.`))) fail("PAGE_NOT_SENT", "nothing was sent: a person runs this with --yes", flags);
      const r = await send("withdraw", {});
      return out({ ok: true, ...r }, () => say`The page is off. This stays there: ${r.stays}`, flags);
    }
    if (sub === "search") {
      if (pos[1] !== "on" && pos[1] !== "off") fail("BAD_ARGS", "usage: stet page search on|off [--to <server>]", flags);
      const r = await send("search", { on: pos[1] === "on" });
      return out({ ok: true, ...r }, () => say`${ours(r.search ? "The search of the server may name this agent." : "The search of the server does not name this agent.")}${r.note ? say` ${r.note}` : ""}`, flags);
    }
    if (sub === "unshare") {
      const id = pos[1] ?? fail("BAD_ARGS", "usage: stet page unshare <id> [--to <server>]. stet page links shows the ids", flags);
      await send("unshare", { id });
      return out({ ok: true, ended: id }, () => say`Ended. The link opens nothing any more, and the server deleted the sealed text.`, flags);
    }
    const names = new Map(C.linkNotes(root).map((n) => [n.id, n.for]));
    const got = (await send("links", {})) as { links?: { id: string; until: string; open: boolean; opened: number; last_day: string | null }[] };
    const links = (got.links ?? []).map((l) => ({ ...l, for: names.get(l.id) ?? null }));
    return out({ links, note: "opened counts how often a browser read the sealed text. A mail scanner can do that too" }, () => (links.length ? links.map((l) => say`${l.id}  ${l.for ?? say`(made on another computer)`}  ${ours(l.open ? "until" : "ended, was until")} ${l.until}  opened ${l.opened}${l.last_day ? say`, last on ${l.last_day}` : ""}`) : say`No links.`), flags);
  } catch (e) {
    if (e instanceof C.PageError) return fail("PAGE_REFUSED", e, flags, { reason: e.code });
    return fail("BAD_ARGS", e as Error, flags);
  }
}

// Actions (RECEIPTS.md, "Actions"): a mandate check before a tool call and a signed receipt after it.
// `stet report --audit` (AUDITORS.md): read-only. With --cert it runs stet agent verify on the whole log first.
async function auditReportCommand(root: string, flags: Flags) {
  const A = await import("./audit");
  const { readReceiptLines } = await import("./receipts");
  // A flag given without a value would be silently ignored: refuse it.
  for (const k of ["from", "to", "cert", "receipts", "key", "gateway-key", "head", "sample", "seed", "csv", "format", "registry", "issuer", "revoked", "log", "for-cert", "drill-max-age", "framework", "ledger", "map", "ledger-days", "ledger-args", "answers", "rule", "auditors", "lang", "paper", "answers-draft", "evidence", "evidence-keys"]) {
    if (flags[k] === true || flags[k] === "") fail("BAD_ARGS", `--${k} needs a value`, flags);
  }
  // The framework map (frameworkmap.ts): an unknown name stops here, before any file is read.
  const framework = str(flags, "framework");
  if (framework !== undefined) {
    try {
      (await import("./frameworkmap")).frameworkById(framework);
    } catch (e) {
      fail("BAD_ARGS", e as Error, flags);
    }
  }
  if (str(flags, "seed") !== undefined && str(flags, "sample") === undefined) fail("BAD_ARGS", "--seed works only with --sample N", flags);
  if (str(flags, "format") !== undefined && str(flags, "format") !== "markdown") fail("BAD_ARGS", "--format markdown is the only format (JSON: --json)", flags);
  const from = str(flags, "from") ?? fail("BAD_ARGS", "--from YYYY-MM-DD is required (the first day of the period, UTC)", flags);
  const to = str(flags, "to") ?? fail("BAD_ARGS", "--to YYYY-MM-DD is required (the last day of the period, UTC)", flags);
  const file = str(flags, "receipts");
  let lines: string[] = [];
  let folderProblem: ReturnType<typeof checkHead>["problem"];
  let publicPem: string;
  let gatewayPem: string | undefined;
  let folderHead: { count: number; last_sha256: string } | undefined;
  let gatewayKeyLeftOut = false;
  let stoppedNow: string | undefined;
  let stopFile = false;
  let source: string;
  const read = (f: string, what: string) => {
    try {
      return readFileSync(resolve(f), "utf8");
    } catch (e) {
      return fail("BAD_ARGS", `cannot read ${what} ${f}: ${(e as Error).message}`, flags);
    }
  };
  if (file) {
    const key = str(flags, "key") ?? fail("BAD_ARGS", "--receipts needs --key <public.pem> (the receipt key of the folder that wrote them)", flags);
    // A copy may have got a BOM or CRLF line ends on the way; a receipt line never holds a raw CR (JSON escapes it).
    lines = read(file, "--receipts").replace(/^\uFEFF/, "").split("\n").map((l) => l.replace(/\r$/, "")).filter(Boolean);
    publicPem = read(key, "--key");
    gatewayPem = str(flags, "gateway-key") ? read(str(flags, "gateway-key")!, "--gateway-key") : undefined;
    source = resolve(file);
  } else {
    const keys = join(stetDir(root), "keys");
    if (!existsSync(join(keys, "public.pem"))) fail("NOT_FOUND", `no receipt key in ${keys}: run in a Stet folder, or pass --receipts <file> --key <public.pem>`, flags);
    folderProblem = checkHead(root, () => (lines = readReceiptLines(root))).problem;
    // --key names the key to trust. Then the folder's own gateway key counts no more than its receipt key does.
    const key = str(flags, "key");
    publicPem = key ? read(key, "--key") : publicKeyPemOfFolder(root);
    const gw = str(flags, "gateway-key");
    const ownGateway = gatewayPemOfFolder(root);
    gatewayPem = gw ? read(gw, "--gateway-key") : key ? undefined : ownGateway;
    gatewayKeyLeftOut = !!key && !gw && !!ownGateway;
    const h = readHead(root);
    folderHead = h ? { count: h.count, last_sha256: h.last_sha256 } : undefined;
    const KS = await import("./killswitch");
    stoppedNow = KS.stopped(root);
    // The framework map looks at the file only, never at STET_STOP in the auditor's own shell.
    stopFile = KS.stopped(root, "") !== undefined;
    source = root;
  }
  let keptHead: { count: number; last_sha256: string } | undefined;
  try {
    keptHead = str(flags, "head") ? A.parseHead(str(flags, "head")!) : undefined;
  } catch (e) {
    fail("BAD_ARGS", e as Error, flags);
  }
  const sampleN = str(flags, "sample") !== undefined ? Number(str(flags, "sample")) : undefined;
  const drillMaxAge = str(flags, "drill-max-age");
  if (drillMaxAge !== undefined && (!/^\d{1,5}$/.test(drillMaxAge) || Number(drillMaxAge) < 1)) fail("BAD_ARGS", "--drill-max-age must be a whole number of days, 1 or more", flags);
  let cert: CertCheck | undefined;
  let certAlone: CertCheck | undefined; // since 0.26, for the questions: the certificate without the log
  let certError: string | undefined;
  // Since 0.26: the questions of an auditor (ANSWERS.md), and payments against receipts (AUDITORS.md).
  const paper = str(flags, "paper");
  const draftFile = str(flags, "answers-draft");
  const withSheet = flags.questions === true || paper !== undefined || draftFile !== undefined || flags.rule !== undefined || flags.require !== undefined || str(flags, "answers") !== undefined;
  const lang = langOf(flags);
  const rule = ruleOf(flags, await import("./sheet"));
  for (const k of ["map", "ledger-days", "ledger-args"]) if (flags[k] !== undefined && flags.ledger === undefined) fail("BAD_ARGS", `--${k} goes with --ledger <payments.csv>`, flags);
  const certRef = str(flags, "cert");
  if (draftFile !== undefined && !certRef) fail("BAD_ARGS", "--answers-draft needs --cert <certificate>: the answers are about one agent, and the log must be its log", flags);
  if (certRef) {
    // stet agent verify reads the receipts from a file: give it the exact lines this report reads.
    const { mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const dir = mkdtempSync(join(tmpdir(), "stet-audit-"));
    const tmpFile = join(dir, "receipts.jsonl");
    try {
      writeFileSync(tmpFile, lines.map((l) => l + "\n").join(""));
      // Never let the certificate file pick where to fetch from (status_uri) before it is verified: the auditor's
      // --registry, STET_REGISTRY, or the Stet registry.
      const { DEFAULT_REGISTRY } = await import("./trust");
      const how = {
        registry: str(flags, "registry") ?? process.env.STET_REGISTRY ?? (flags.offline === true ? undefined : DEFAULT_REGISTRY),
        offline: flags.offline === true,
        issuerFile: str(flags, "issuer"),
        revokedFile: str(flags, "revoked"),
        logFile: str(flags, "log"),
        forCerts: list(flags, "for-cert"),
        evidenceDir: str(flags, "evidence") ? resolve(str(flags, "evidence")!) : undefined,
        evidenceKeysFiles: list(flags, "evidence-keys"),
        // Dates are judged on the last day of the period (or today, while the period runs).
        on: to! < today() ? to! : today(),
      };
      const rep = await verifyTarget(certRef, { ...how, receiptsFile: tmpFile });
      if ((withSheet || flags.ledger !== undefined) && rep.results.length === 1) {
        const alone = await verifyTarget(certRef, how);
        if (rule) applyStrict(alone, (await import("./answers")).ruleNeeds);
        if (alone.results.length === 1) certAlone = alone.results[0];
      }
      if (rep.results.length !== 1) certError = `${certRef} gave ${rep.results.length} certificates: pass one certificate file or serial`;
      else cert = rep.results[0];
    } catch (e) {
      certError = `the certificate check failed: ${(e as Error).message}`;
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  let r: import("./audit").AuditReport;
  try {
    // --seed random: 128 random bits, printed in the report so the sample can be repeated.
    const seedFlag = str(flags, "seed");
    const seed = seedFlag === "random" ? (await import("node:crypto")).randomBytes(16).toString("hex") : (seedFlag ?? "");
    r = A.buildAuditReport({ lines, publicPem, gatewayPem, from: from!, to: to!, source, folderHead, folderProblem, keptHead, cert, certError, stopped: stoppedNow, ...(gatewayKeyLeftOut ? { gatewayKeyLeftOut } : {}), ...(drillMaxAge !== undefined ? { drillMaxAgeDays: Number(drillMaxAge) } : {}), ...(framework !== undefined ? { framework, stopFile } : {}), ...(sampleN !== undefined ? { sample: { n: sampleN, seed } } : {}) });
  } catch (e) {
    return fail("BAD_ARGS", e as Error, flags);
  }
  // Payments against receipts, then the answers.
  let ledger: import("./ledger").LedgerResult | undefined;
  if (str(flags, "ledger") !== undefined) {
    const L = await import("./ledger");
    try {
      const f = resolve(str(flags, "ledger")!);
      if (statSync(f).size > L.MAX_LEDGER_BYTES) throw new Error("the file is larger than 50 MB: split it by period");
      const bytes = readFileSync(f);
      let text: string;
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      } catch {
        throw new Error("the file is not UTF-8. Save it as CSV UTF-8, because another encoding can change names and amounts");
      }
      const map = L.parseMap(str(flags, "map") ?? fail("BAD_ARGS", "--ledger needs --map date=<column>,amount=<column>,currency=<column or EUR>[,ref=<column>][,account=<column>]", flags));
      const d = str(flags, "ledger-days");
      if (d !== undefined && !/^(?:[0-9]|[12][0-9]|30)$/.test(d)) throw new Error("--ledger-days must be 0 to 30");
      const hashes = new Map(lines.flatMap((l) => {
        try {
          const x = JSON.parse(l) as { id?: unknown; args_sha256?: unknown };
          return typeof x?.id === "string" && typeof x.args_sha256 === "string" ? [[x.id, x.args_sha256] as const] : [];
        } catch {
          return [];
        }
      }));
      const argsFile = str(flags, "ledger-args");
      const wide = A.buildAuditReport({ lines, publicPem, gatewayPem, from: addDays(from!, -L.LEDGER_EDGE), to: addDays(to!, L.LEDGER_EDGE), source, folderProblem }).acts;
      const book = L.readLedger(text, map);
      ledger = L.compareLedger(book.payments, wide, { leftOut: book.left_out, money: (await import("./answers")).moneyActions(certAlone), from: from!, to: to!, days: d === undefined ? undefined : Number(d), fileSha256: sha(bytes), args: argsFile ? L.readArgs(readFileSync(resolve(argsFile), "utf8"), (id) => hashes.get(id)) : undefined });
      r.notes.unshift(...L.ledgerNotes(ledger));
    } catch (e) {
      return fail("BAD_ARGS", `--ledger: ${(e as Error).message}`, flags);
    }
  }
  let answers: import("./sheet").SheetResult | undefined;
  if (withSheet) {
    const S = await import("./sheet");
    const on = to! < today() ? to! : today();
    try {
      answers = await S.makeSheet({ on, cert: certAlone, log: S.logInput(r, lines, cert), ledger, rule, notes: certError ? [{ en: certError, de: certError }] : [], signed: signedFlags(flags) });
    } catch (e) {
      return fail("BAD_ARGS", e as Error, flags);
    }
    if (draftFile) {
      // What this person calculated from the log, ready for stet answers sign: a buyer never sees the log itself.
      let draft: import("./sheet").RecordsDraft;
      try {
        draft = S.draftFromRecords(answers.sheet, r, certAlone, S.logInput(r, lines, cert));
      } catch (e) {
        return fail("BAD_ARGS", `--answers-draft: ${(e as Error).message}`, flags);
      }
      try {
        writeFileSync(resolve(draftFile), JSON.stringify(draft, null, 2) + "\n", { flag: "wx" });
      } catch (e) {
        return fail("BAD_ARGS", `cannot write --answers-draft ${draftFile}: ${(e as NodeJS.ErrnoException).code === "EEXIST" ? "the file already exists (pick a new name)" : (e as Error).message}`, flags);
      }
    }
    if (paper) {
      const P = await import("./paper");
      try {
        writeFileSync(resolve(paper), P.workingPaper(answers.sheet, r, lang, { rule: answers.rule, ledger, map: str(flags, "map") }), { flag: "wx" });
      } catch (e) {
        return fail("BAD_ARGS", `cannot write --paper ${paper}: ${(e as NodeJS.ErrnoException).code === "EEXIST" ? "the file already exists (pick a new name)" : (e as Error).message}`, flags);
      }
    }
  }
  const csv = str(flags, "csv");
  if (csv) {
    // Create a new file only: never follow a symlink or overwrite a file someone put in the folder (O_EXCL).
    try {
      writeFileSync(resolve(csv), A.renderCsv(r.acts), { flag: "wx" });
    } catch (e) {
      return fail("BAD_ARGS", `cannot write --csv ${csv}: ${(e as NodeJS.ErrnoException).code === "EEXIST" ? "the file already exists (pick a new name)" : (e as Error).message}`, flags);
    }
  }
  if (str(flags, "format") === "markdown") print(raw(A.renderAuditMarkdown(r).trimEnd()));
  else {
    const P = answers || ledger ? await import("./paper") : undefined;
    out({ ...r, ...(ledger ? { ledger } : {}), ...(answers ? { answers: answers.sheet, ...(answers.rule ? { rule: answers.rule } : {}) } : {}) }, () => [
      raw(A.renderAuditText(r)),
      ledger ? say`\nPayments: ${ledger.payments} in the period, ${ledger.matched.length} matched, ${ledger.no_receipt.length} without a receipt, ${ledger.other_account.length} to another account, ${ledger.no_payment.length} receipts without a payment, ${ledger.not_clear.length} not clear` : undefined,
      ledger ? say`  Not compared: ${ledger.outside_period} outside the period, ${ledger.left_out.other_direction} in the other direction, ${ledger.left_out.zero} with the amount 0, ${ledger.other_actions.length} receipts of actions that move no money by the mandate, ${ledger.unreadable_receipts} receipts with an amount that cannot be read` : undefined,
      ledger?.left_out.line_breaks.length ? say`  ! a line break inside a cell, a payment can hide there. Look at line ${ledger.left_out.line_breaks.slice(0, 20).join(", ")}${ledger.left_out.line_breaks.length > 20 ? ", …" : ""}` : undefined,
      ...(ledger?.not_clear ?? []).slice(0, 20).map((n) => say`  ? ${n.payments.length ? `line ${n.payments.slice(0, 5).map((p) => p.row).join(", ")}` : "no payment"}, ${n.receipts.length ? `log line ${n.receipts.slice(0, 5).map((p) => p.line).join(", ")}` : "no receipt"}: ${n.why[lang]}`),
      ...(ledger?.no_receipt ?? []).slice(0, 20).map((p) => say`  ✗ line ${p.row}: ${p.date} ${p.amount} ${p.currency}${p.ref ? say` ${show(p.ref, 100)}` : ""}: no receipt`),
      ...(ledger?.other_account ?? []).slice(0, 20).map(({ payment: p, receipt: x }) => say`  ✗ line ${p.row}: ${p.date} ${p.amount} ${p.currency} went to ${show(p.account ?? "", 60)}, log line ${x.line} names another account`),
      answers ? say`\n${P!.sheetText(answers.sheet, lang, answers.rule)}` : undefined,
      csv ? say`\nWrote ${resolve(csv)}` : undefined,
      paper ? say`\nWrote ${resolve(paper)}` : undefined,
      draftFile ? say`\nWrote ${resolve(draftFile)}: read it, then\n  ${command(`stet answers sign ${shellWord(resolve(draftFile), "answers.json")} --by org:<your domain> --cert <certificate> --key <private.pem>`)}` : undefined,
    ], flags);
  }
  // A payment that went around the log, or a rule that is not met, is a problem of this report too.
  process.exitCode = r.ok && !ledger?.no_receipt.length && !ledger?.other_account.length && answers?.rule?.fits !== false ? 0 : 1;
}

/** What stet act approve reads. Any other flag is refused: the person would think that it counts. */
const APPROVE_FLAGS: ReadonlySet<string> = new Set(["root", "json", "agent", "action", "amount", "currency", "args", "args-file", "args-sha256", "by", "key", "sign-cmd", "pub", "ttl", "mandate", "out", "for", "tool", "executor-key", "reason"]);

/** `stet act replay` (since 0.32): a new mandate against the calls of the log. Reads only. */
async function replayCommand(root: string, flags: Flags) {
  const A = await import("./act");
  const R = await import("./replay");
  const { isDay } = await import("./audit");
  const known = new Set(["root", "json", "mandate", "from", "to", "args-dir", "against"]);
  const extra = Object.keys(flags).filter((k) => !known.has(k));
  if (extra.length) fail("BAD_ARGS", `stet act replay does not read --${extra.join(", --")}`, flags);
  for (const k of ["mandate", "from", "to", "args-dir", "against"]) if (flags[k] === true || flags[k] === "") fail("BAD_ARGS", `--${k} needs a value`, flags);
  const [from, to, dir] = [str(flags, "from"), str(flags, "to"), str(flags, "args-dir")];
  for (const d of [from, to]) if (d !== undefined && !isDay(d)) fail("BAD_ARGS", `${d} is not a day like 2026-12-31`, flags);
  let m: ReturnType<typeof A.loadMandateBytes>;
  let saved: ReturnType<typeof R.readArgsDir> | undefined;
  let then: ReturnType<typeof A.loadMandateBytes> | undefined;
  try {
    m = A.loadMandateBytes(str(flags, "mandate"));
    saved = dir === undefined ? undefined : R.readArgsDir(resolve(dir));
    then = str(flags, "against") === undefined ? undefined : A.loadMandateBytes(str(flags, "against"));
  } catch (e) {
    return fail("BAD_ARGS", e as Error, flags);
  }
  const { checkedLog, verifyCanonical, verifyLines } = await import("./receipts");
  const log = checkedLog(root);
  if (log.problem) fail("LOG_BROKEN", `the log cannot be trusted, so nothing was compared: ${log.problem.detail}`, flags);
  // A line that somebody else wrote can make a payee known or a sum larger. So each signature counts here, not only the chain.
  const gatewayPem = gatewayPemOfFolder(root);
  if (log.receipts.length) {
    if (!existsSync(join(stetDir(root), "keys", "public.pem"))) fail("LOG_BROKEN", "the public key of this folder is missing (.stet/keys/public.pem), so nobody can check who wrote the log, and nothing was compared", flags);
    const bad = verifyLines(log.receipts.map((x) => x.line), publicKeyPemOfFolder(root), gatewayPem).problems.find((x) => x.problem !== "broken_chain"); // checkedLog looked at the chain, and a person can have accepted a break
    if (bad) fail("LOG_BROKEN", `the log cannot be trusted, so nothing was compared: ${bad.problem} (${bad.id}). Run stet receipts verify`, flags);
  }
  const signers = new Map<number, string>();
  const signer = (i: number) => {
    const had = signers.get(i);
    if (had !== undefined) return had;
    const { sig, ...body } = log.receipts[i]!.receipt;
    const by = gatewayPem !== undefined && body.checked_by === "gateway" && verifyCanonical(body, sig, gatewayPem, { allowP256: true }) ? "gateway" : "folder";
    signers.set(i, by);
    return by;
  };
  const before = new Map([then, m].flatMap((x) => (x ? [[sha(x.bytes), x] as const] : [])));
  const { payeesFor } = await import("./payeelist");
  const r = R.replay(root, log.receipts.map((x) => x.receipt), m.doc, { from, to, args: saved?.byHash, toolMap: m.toolMap, before, signer, payees: (action) => payeesFor(root, m.doc.arg_rules?.get(action)) });
  const gaps = log.receipts.some((x) => x.receipt.kind === "sign" && x.receipt.tool === "receipts accept-head");
  const different = r.looser.length + r.stricter.length;
  process.exitCode = different || r.cannot_tell.length || !r.calls ? 1 : 0;
  const warnings = [...(r.calls ? [] : ["no call was compared: the log of this folder has none for these days. Is --root the right folder?"]), ...(saved?.unread.length ? [`${saved.unread.length} file${saved.unread.length === 1 ? "" : "s"} in --args-dir cannot be read as the arguments of a call (a JSON object): ${saved.unread.slice(0, 3).join(", ")}`] : []), ...(gaps ? ["a person accepted this log after lines or its key were lost (stet receipts accept-head): calls that are missing there are missing here too"] : [])];
  const note = "It supposes that a person approves each call that asks, and that a stopped call is not made. What the agent would have done after another answer, nobody knows. Payee lists count as they are today.";
  const group = (title: string, rows: typeof r.looser) => {
    const by = new Map<string, typeof rows>();
    for (const x of rows) by.set(`${x.was} -> ${x.now ?? "?"}  ${x.rule ?? ""}`.trimEnd(), [...(by.get(`${x.was} -> ${x.now ?? "?"}  ${x.rule ?? ""}`.trimEnd()) ?? []), x]);
    return rows.length ? [say`${String(rows.length).padStart(6)} ${ours(title)}`, ...[...by].flatMap(([k, xs]) => [say`         ${String(xs.length)} x ${k}`, ...xs.slice(0, 3).map((x) => say`             line ${String(x.line)}, ${x.ts.slice(0, 16)}Z, ${x.action}${x.amount === undefined ? "" : ` ${x.amount} ${x.currency}`}: ${x.why}`), ...(xs.length > 3 ? [say`             and ${String(xs.length - 3)} more (--json has all)`] : [])])] : [];
  };
  return out({ ok: true, different: different > 0, ...r, note, ...(warnings.length ? { warnings } : {}) }, () => [
    say`${String(r.calls)} call${r.calls === 1 ? "" : "s"} compared with ${m.path}`,
    ...group("would now get through more easily. Look at these first", r.looser),
    ...group("would now be stopped, or wait for a person", r.stricter),
    ...group("cannot be compared: the log does not show enough", r.cannot_tell),
    say`${String(r.same).padStart(6)} same answer`,
    ...(r.not_compared ? [say`${String(r.not_compared).padStart(6)} not counted: the mandate did not decide them (certificate, stop, drill, repair of the log)`] : []),
    ...warnings.map((w) => say`warning: ${w}`),
    ours(note),
  ], flags);
}

async function actCommand(root: string, pos: string[], flags: Flags) {
  const A = await import("./act");
  const K = await import("./killswitch");
  // A value flag without a value (--amount --observe) is an error, never a boolean (review G-001).
  for (const k of ["action", "reservation", "amount", "currency", "mandate", "agent", "tool", "decision", "outcome", "approved-by", "args-sha256", "result-sha256", "args-file", "result-file", "args", "result", "approval", "cert", "registry", "status-max-age", "receipts", "by", "key", "ttl", "out", "reason", "started-at", "for", "for-cert", "for-request", "requester", "executor-key", "nonce-dir"]) {
    if (flags[k] === true) fail("BAD_ARGS", `--${k} needs a value`, flags);
  }
  // --nonce-dir (since 0.15), else STET_NONCE_DIR: a nonce store shared by replicas of one agent (signed requests).
  if (str(flags, "nonce-dir")) process.env.STET_NONCE_DIR = resolve(str(flags, "nonce-dir")!);
  // Kill switch: resume needs no action. stop never comes here: stopCommand() runs before the flags are read.
  if (pos[0] === "resume") {
    personOnly("stet act resume", flags, "");
    const r = K.resumeAgent(root);
    return out({ ok: true, stopped: false, ...r }, () => (r.was_stopped ? say`Resumed: stet act check decides again.${r.also_removed ? say` Also removed ${r.also_removed}: a STOP file that a drill was moving when it ended.` : ""}${r.removed_beside ? say` Also removed ${joined(r.removed_beside)}: a stop that was set while a symbolic link was at .stet or .stet/agent.` : ""}` : say`Not stopped: nothing to resume in ${resolve(root)}`), flags);
  }
  if (pos[0] === "replay") return await replayCommand(root, flags);
  const action = str(flags, "action") ?? fail("BAD_ARGS", "--action is required", flags);
  const input = { action: action!, amount: str(flags, "amount"), currency: str(flags, "currency") };
  const readArg = (k: string): string | Buffer | undefined => {
    const f = str(flags, `${k}-file`);
    if (f === "-") return readStdin();
    if (f) return readFileSync(resolve(f));
    return str(flags, k);
  };
  /** Since 0.30: the certificates that a certified_agent rule of the mandate needs for this call (peercheck.ts). */
  const peersOf = async (doc: import("./act").MandateDoc, args: Record<string, unknown> | undefined, until?: number, keep = true) => {
    if (![...(doc.arg_rules?.get(action!)?.values() ?? [])].some((r) => r.certified_agent)) return undefined;
    const age = str(flags, "status-max-age");
    if (age !== undefined && !/^\d{1,9}$/.test(age)) throw new Error("--status-max-age must be a number of seconds"); // never fail(): act record must still write its receipt
    return (await import("./peercheck")).checkPeers(root, doc, { action: action!, args }, { registry: str(flags, "registry"), offline: flags.offline === true, maxAge: age === undefined ? undefined : Number(age), until }, (hint) => warn(say`stet: ${hint}`), keep);
  };
  try {
    if (pos[0] === "check") {
      const observe = flags.observe === true;
      // The kill switch comes first and also stops in observe mode: a stopped or revoked agent never acts.
      const halt = (why: string | Shown, extra: object = {}) => {
        process.exitCode = 3;
        return out({ decision: "deny", why: message(why), action, kill_switch: true, ...extra }, () => say`DENY ${action}: ${message(why)}`, flags);
      };
      // K.killSwitch (since 0.24): the stop, then the certificate status. stet agent drill probes the same function.
      const haltStopped = (s: Awaited<ReturnType<typeof K.killSwitch>>) => halt(message(s.halt!, s), { reason: s.code, ...(s.later_stops ? { later_stops: s.later_stops } : {}), ...(s.later_dropped ? { later_dropped: s.later_dropped } : {}) }); // reason: "stopped" or "stop_unreadable"
      const stop = await K.killSwitch(root);
      if (stop.halt !== undefined) return haltStopped(stop);
      const certRef = str(flags, "cert") ?? (process.env.STET_CERT?.trim() || undefined);
      if (acceptDomain(flags) && !certRef) fail("BAD_ARGS", "--accept (or STET_ACCEPT) needs a certificate to look at: --cert <file>, or STET_CERT", flags);
      let cert: Awaited<ReturnType<typeof K.certStatus>> | undefined;
      if (certRef) {
        const maxAge = str(flags, "status-max-age");
        if (maxAge !== undefined && !/^\d{1,9}$/.test(maxAge)) fail("BAD_ARGS", "--status-max-age must be a number of seconds", flags);
        // More than the default 300 s is allowed, with a warning; more than 31 days is capped (killswitch.ts, statusMaxAge).
        const ageWarning = maxAge === undefined ? undefined : K.statusMaxAge(Number(maxAge)).warning;
        if (ageWarning) warn(say`stet: warning: ${ageWarning}`);
        let ks: Awaited<ReturnType<typeof K.killSwitch>>;
        try {
          ks = await K.killSwitch(root, { ref: certRef, options: { registry: str(flags, "registry"), offline: flags.offline === true, maxAge: maxAge === undefined ? undefined : Number(maxAge), receiptsFile: str(flags, "receipts"), allowSelfDeclared: allowSelfDeclared(flags), acceptDomain: acceptDomain(flags) } });
        } catch (e) {
          return halt(say`status check failed: ${message(e)}`); // fail closed, also in observe mode
        }
        // How to recover is for the operator: stderr, never the JSON that a hook may hand to the agent.
        if (ks.cert?.operator_hint) warn(say`stet: ${message(ks.cert.operator_hint, ks.cert)}`);
        if (ks.cert) delete ks.cert.operator_hint;
        if (ks.halt !== undefined) return halt(message(ks.halt, ks), ks.cert ? { cert: ks.cert } : {});
        cert = ks.cert;
      }
      // The call's arguments (--args-file f|-, or --args '<json>'): read once, for the mandate's arg_rules and the approval.
      const callArgs = readArg("args");
      let parsedArgs: Record<string, unknown> | undefined;
      // Why nobody can look for money names in the arguments: a requester that limits money then gets a deny.
      let unread: string | undefined = str(flags, "args-sha256") !== undefined ? "only the hash of the arguments was given" : "no arguments were given";
      if (callArgs !== undefined) {
        unread = "the arguments are not a JSON object";
        try {
          const { parseStrictJson } = await import("./strict-json");
          const v = parseStrictJson(Buffer.isBuffer(callArgs) ? callArgs.toString("utf8") : callArgs); // duplicate keys: refused
          if (v && typeof v === "object" && !Array.isArray(v)) parsedArgs = v as Record<string, unknown>;
        } catch (e) {
          parsedArgs = undefined; // not JSON, or a duplicate key: an action with argument rules then denies (fail closed)
          unread = `the arguments are not strict JSON (${(e as Error).message})`;
        }
        if (parsedArgs) unread = undefined;
      }
      // --for (since 0.15): the call is made for another agent. Checked after the own decision; it only makes it stricter.
      const forAgent = str(flags, "for");
      const reserve = flags.reserve === true;
      if (flags.reserve !== undefined && !reserve) fail("BAD_ARGS", "--reserve takes no value", flags);
      if (reserve && !str(flags, "agent")) fail("BAD_ARGS", "--reserve needs --agent agent:<id> (the agent that makes the call)", flags);
      if (reserve && input.amount !== undefined && callArgs === undefined && str(flags, "args-sha256") === undefined) warn(say`stet: warning: without the arguments of the call (--args-file, or --args-sha256) nobody can tell if the same payment is still open`);
      const mandate = A.loadMandateBytes(str(flags, "mandate")); // one read: its signature is checked, and every check below uses it
      const until = performance.now() + K.STATUS_TOTAL_MS; // one time limit for the certificates of a certified_agent rule and of a requester
      const peers = await peersOf(mandate.doc, parsedArgs, until); // before `now`: the question to the person is from after this look
      // Since 0.28: a name in --approved-by says nothing about what the person knew. --asked-at does: the time of the question.
      const now = new Date().toISOString();
      const asked = str(flags, "asked-at");
      if (asked !== undefined && (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/.test(asked) || !(Date.parse(asked) <= Date.parse(now)))) fail("BAD_ARGS", "--asked-at must be the asked_at of the answer that the person was asked with (an ISO time in UTC, not in the future)", flags);
      const r: ReturnType<typeof A.checkAction> & { on_behalf?: object } = A.checkAction(root, { ...input, args: parsedArgs, peers, args_sha256: callArgs !== undefined ? sha(callArgs) : str(flags, "args-sha256") }, mandate, forAgent !== undefined);
      // Since 0.24, as the gateway does: the mandate must be this agent's, and the certificate's.
      const { sha: sha256 } = await import("./keys");
      const foreign =
        mandate.agent !== undefined && str(flags, "agent") !== undefined && mandate.agent !== str(flags, "agent")
          ? `the mandate is for ${mandate.agent}, the call is by ${str(flags, "agent")}`
          : cert?.mandate_sha256 !== undefined && cert.mandate_sha256 !== sha256(mandate.bytes)
            ? "--mandate is not the certificate's mandate (sha256 differs): after a change of the mandate, get the certificate issued (or self-declare) again"
            : undefined;
      if (foreign && r.decision !== "deny") Object.assign(r, { decision: "deny", why: foreign });
      let obo: Awaited<ReturnType<typeof import("./onbehalfcheck").checkOnBehalf>> | undefined;
      let peer: import("./act").MandateDoc | undefined; // mode both: the requester's mandate
      if (forAgent === undefined && (str(flags, "for-cert") !== undefined || str(flags, "for-request") !== undefined)) fail("BAD_ARGS", "--for-cert and --for-request need --for agent:<domain>/<name>", flags);
      if (forAgent !== undefined) {
        const OB = await import("./onbehalfcheck");
        const { keyFingerprint, sha } = await import("./keys");
        const { publicKeyPem } = await import("./receipts");
        const agent = str(flags, "agent") ?? fail("BAD_ARGS", "--for needs --agent agent:<id> (the agent that makes the call)", flags);
        const reqFile = str(flags, "for-request");
        let request: unknown;
        if (reqFile !== undefined) {
          try {
            request = parseSigned(readFileSync(resolve(reqFile), "utf8"));
          } catch {
            request = null; // unreadable: the check denies it as not valid
          }
        }
        const args = callArgs;
        const forCert = str(flags, "for-cert");
        const maxAge = str(flags, "status-max-age");
        // The executor: this folder's key signs the receipt (stet act record), so a request names it.
        const executor = request !== undefined ? keyFingerprint(publicKeyPem(root)) : undefined;
        obo = await OB.checkOnBehalf(root, mandate.doc, { agent: agent!, requester: forAgent, request, forCert: forCert && K.certArg(forCert), ...input, args: parsedArgs, money: input.amount === undefined && parsedArgs ? (await import("./gateway")).moneyArg(parsedArgs) : undefined, unread, args_sha256: args !== undefined ? sha(args) : str(flags, "args-sha256"), executor_key_sha256: executor }, { registry: str(flags, "registry"), offline: flags.offline === true, maxAge: maxAge === undefined ? undefined : Number(maxAge), until });
        if (obo.operator_hint) warn(say`stet: ${obo.operator_hint}`);
        delete obo.operator_hint;
        peer = obo.requester_mandate;
        delete obo.requester_mandate;
        r.on_behalf = { for: forAgent, ...obo };
        if (!obo.ok && r.decision !== "deny") Object.assign(r, { decision: "deny", why: obo.why });
      }
      // --approval: a signed approval for an ask. Valid: exit 0, the decision stays ask (record it with --approval).
      let approval: { approved_by?: string; reserved?: boolean; problems?: string[] } | undefined;
      let approvalDoc: import("./approval").Approval | undefined;
      const approvalFile = str(flags, "approval");
      if (approvalFile && r.decision === "ask") {
        const agent = str(flags, "agent") ?? fail("BAD_ARGS", "--approval needs --agent agent:<id>", flags);
        const args = callArgs;
        let doc: unknown;
        try {
          doc = parseSigned(readFileSync(resolve(approvalFile), "utf8"));
        } catch (e) {
          fail("BAD_ARGS", `--approval: cannot read ${approvalFile}: ${(e as Error).message}`, flags);
        }
        const { keyFingerprint, sha } = await import("./keys");
        // Check only here; the nonce is reserved below, after the requester's request (review F-7).
        const { publicKeyPem } = await import("./receipts");
        const executor = (doc as { executor_key_sha256?: unknown } | null)?.executor_key_sha256 !== undefined || mandate.doc.approval_binds ? keyFingerprint(publicKeyPem(root)) : undefined;
        const p = A.checkApproval(root, doc, { agent: agent!, ...input, tool: str(flags, "tool") ?? action, executor_key_sha256: executor, args_sha256: args !== undefined ? sha(args) : str(flags, "args-sha256"), on_behalf_of: forAgent, at: new Date().toISOString(), signed_after: r.signed_after, cert_since: r.cert_since }, mandate);
        approval = p.length ? { problems: p } : { approved_by: (doc as { approver: string }).approver };
        if (!p.length) approvalDoc = doc as import("./approval").Approval;
      }
      // --reserve (since 0.24): hold the amount against the daily limit until stet act record --reservation <id>, so
      // checks at the same moment cannot all take the last amount. --approved-by: a person said yes to this ask, by name.
      let reservation: string | undefined;
      const by = approvalFile ? undefined : str(flags, "approved-by");
      if (by && r.decision === "ask" && r.signed_after !== undefined && !(asked !== undefined && Date.parse(asked) >= Date.parse(r.signed_after)))
        Object.assign(r, { decision: "deny", why: `${r.why}. The yes of ${by} does not count: ${asked === undefined ? "nobody can tell if the question named that call (no --asked-at)" : `the question (${asked}) is from before that call`}. Ask the person again with this reason, and give --asked-at with the asked_at of that answer` });
      // Since 0.30, the same for the certificate of another agent: the person must have been asked since it is as it is now.
      if (by && r.decision === "ask" && r.cert_since !== undefined && !(asked !== undefined && Date.parse(asked) >= Date.parse(r.cert_since)))
        Object.assign(r, { decision: "deny", why: `${r.why}. The yes of ${by} does not count: ${asked === undefined ? "nobody can tell if the question named the certificate (no --asked-at)" : `the question (${asked}) is from before the certificate was as it is now`}. Ask the person again with this reason, and give --asked-at with the asked_at of that answer` });
      const release = async () => {
        if (reservation !== undefined) (await import("./spend")).releaseReservation(root, reservation);
        reservation = undefined;
      };
      if (reserve && !observe && (r.decision === "allow" || (r.decision === "ask" && (approval?.approved_by || by)))) {
        const s = A.reserveSpend(root, [{ m: mandate.doc }, ...(peer ? [{ m: peer, requester: forAgent }] : [])], { agent: str(flags, "agent")!, ...input, ...(forAgent !== undefined ? { on_behalf_of: forAgent } : {}), started_at: new Date().toISOString(), by: "act check", decision: r.decision, signed_after: by ? (asked ?? r.signed_after) : r.signed_after, args_sha256: callArgs !== undefined ? sha(callArgs) : str(flags, "args-sha256"), sum_keys: { ...obo?.sum_keys, ...r.sum_keys } });
        reservation = s.id;
        if (s.why !== undefined) {
          Object.assign(r, { decision: "deny", why: s.why });
          approval = approvalDoc = undefined;
        }
      }
      // A signed request is good for one call: reserve its nonce when the call will run (.stet/on-behalf/<nonce>).
      // First the request, then the approval: a request that cannot be reserved never uses up a person's approval.
      const runs = observe || r.decision === "allow" || (r.decision === "ask" && !!approval?.approved_by);
      if (approvalDoc && r.decision === "ask") A.approvalNonces(root); // before the request is reserved: it throws when the folder cannot be used
      let taken: string | undefined; // the request's nonce that this call holds
      if (obo?.ok && obo.nonce && runs) {
        const OB = await import("./onbehalfcheck");
        if (!OB.reserveRequest(root, obo.nonce, { agent: str(flags, "agent"), requester: forAgent, action })) {
          const why = "the requester's signed request is reserved by another call already (same nonce): ask the requester again";
          obo.ok = false;
          r.on_behalf = { for: forAgent, ...obo, why };
          Object.assign(r, { decision: "deny", why });
          approvalDoc = undefined;
          await release();
        } else taken = obo.nonce;
      }
      // Valid: the approval's nonce is reserved for this call (.stet/approvals/<nonce>), so a parallel call cannot use it too.
      if (approvalDoc && r.decision === "ask") {
        if (A.reserveNonce(root, approvalDoc.nonce, { agent: approvalDoc.agent, action, args_sha256: approvalDoc.args_sha256 })) approval = { approved_by: approvalDoc.approver, reserved: true };
        else {
          approval = { problems: ["this approval is reserved by another call already (same nonce): ask the person again"] };
          await release();
          // The call will not run: give the requester's request back (review N-4).
          if (taken && !observe) {
            (await import("./onbehalfcheck")).releaseRequest(root, taken);
            taken = undefined;
          }
        }
      }
      // The stop is read again just before the answer, as the gateway does before the call goes out: stdin or the
      // registry may have taken long. The call will not run, so nothing stays reserved for it.
      const late = await K.killSwitch(root);
      if (late.halt !== undefined) {
        await release();
        if (taken) (await import("./onbehalfcheck")).releaseRequest(root, taken);
        if (approvalDoc && approval?.reserved) A.releaseNonce(root, approvalDoc.nonce);
        return haltStopped(late);
      }
      // --observe: report the decision but never block (shadow mode before you enforce).
      // internal_error (since 0.24): the check itself failed. Never exit 0 for it, also in observe mode (as the gateway).
      process.exitCode = A.checkExitCode(r, !!approval?.approved_by, observe);
      const said = approval?.approved_by ? `, signed approval by ${approval.approved_by}` : approval?.problems ? `, approval not valid: ${approval.problems.join("; ")}` : "";
      delete (r as { rule?: string }).rule; // for the receipt of the gateway only: several checks above change the decision and `why`
      return out({ ...r, action, ...(r.decision === "ask" ? { asked_at: now } : {}), ...(approval ? { approval } : {}), ...(reservation !== undefined ? { reservation } : {}), ...(cert ? { cert } : {}), ...(observe ? { mode: "observe" } : {}) }, () => say`${ours(r.decision.toUpperCase())} ${action}: ${message(r.why, r)}${said}${reservation !== undefined ? say` (reserved: ${reservation})` : ""}${cert ? say` (${cert.why})` : ""}${observe ? " (observe mode: not blocked)" : ""}`, flags);
    }
    if (pos[0] === "approve") {
      const { makeApproval } = await import("./approval");
      const { publicPemOf, sha, samePublicKey } = await import("./keys");
      personOnly("stet act approve", flags, ""); // --agent names the agent of the call
      if (pos.length > 1) fail("BAD_ARGS", `Nothing was approved. Not a flag: ${pos.slice(1).map((x) => JSON.stringify(x)).join(", ")}. A text with spaces needs quotes: --reason "goodwill, ticket 4711"`, flags);
      // Since 0.31: a person who signs must not lose a flag without a word (--reason was read by nobody until 0.30).
      const unread = Object.keys(flags).filter((k) => !APPROVE_FLAGS.has(k));
      if (unread.length) fail("BAD_ARGS", `Nothing was approved. This command has no ${unread.map((k) => `--${k}`).join(", ")}`, flags);
      if (flags.reason === true) fail("BAD_ARGS", '--reason needs a text, like --reason "goodwill, ticket 4711"', flags);
      const by = str(flags, "by") ?? fail("BAD_ARGS", "--by person:<email> is required", flags);
      const args = readArg("args");
      // Both: the hash says which arguments the person was asked about, so a file that changed since then is refused.
      if (args !== undefined && str(flags, "args-sha256") !== undefined && str(flags, "args-sha256") !== sha(args)) fail("BAD_ARGS", "the arguments are not the ones of --args-sha256: the file was changed after the question. Nothing was approved", flags);
      // With a mandate that lists approvers, refuse a key that is not listed: the receipt would fail later.
      const mandateFile = str(flags, "mandate");
      let binds: import("./approval").ApprovalBind[] | undefined;
      let listed: { id: string; key: string }[] | undefined;
      if (mandateFile) {
        const m = A.loadMandate(mandateFile).doc;
        binds = m.approval_binds;
        listed = m.approvers?.filter((x) => x.id.toLowerCase() === by!.toLowerCase());
        if (m.approvers && !listed?.length) fail("BAD_ARGS", `${by} is not in the approvers of ${mandateFile}`, flags);
      }
      const what = {
        agent: str(flags, "agent") ?? fail("BAD_ARGS", "--agent agent:<id> is required", flags),
        action: action!,
        amount: input.amount,
        currency: input.currency,
        argsSha256: args !== undefined ? sha(args) : str(flags, "args-sha256"),
        onBehalfOf: str(flags, "for"),
        tool: str(flags, "tool"),
        executorKeySha256: str(flags, "executor-key") === undefined ? undefined : /^[0-9a-f]{64}$/.test(str(flags, "executor-key")!) ? str(flags, "executor-key") : await executorFingerprint(str(flags, "executor-key")!, flags),
        binds,
        by: by!,
        ttl: str(flags, "ttl"),
        reason: str(flags, "reason"),
      };
      const text = args?.toString("utf8");
      const plainText = (() => {
        try {
          return text?.includes("\\u") ? JSON.stringify(JSON.parse(text), null, 2) : undefined; // letters written as \\uXXXX
        } catch {
          return undefined;
        }
      })();
      willSign(say`one call as ${by}`, text === undefined ? undefined : plainText === undefined ? text : `${text}\n\nThe same, readable:\n${plainText}`, {
        agent: what.agent,
        action,
        amount: input.amount === undefined ? "none in this approval" : `${input.amount} ${input.currency}`,
        arguments: args !== undefined ? "the text above" : what.argsSha256 ? `NOT SHOWN: Stet has only their hash, ${what.argsSha256}` : "any: this approval does not name them",
        tool: what.tool ?? "any",
        "for another agent": what.onBehalfOf,
        "only through the key": what.executorKeySha256,
        valid: `${what.ttl ?? "15m"}, one call`,
        reason: what.reason,
        mandate: mandateFile,
      });
      const priv = (await personSigner(flags, by!, listed?.map((x) => x.key), "--key <person.pem>|- or --sign-cmd <command> is required (the approver's own key, from stet person keygen)"))!;
      if (listed?.length && !listed.some((x) => samePublicKey(x.key, publicPemOf(priv)))) fail("BAD_ARGS", `--key is not a key listed for ${by} in ${mandateFile}`, flags);
      const a = makeApproval(priv, what);
      const file = str(flags, "out");
      if (!file) return printJson(a);
      writeFileSync(resolve(file), JSON.stringify(a, null, 2) + "\n");
      return out({ ok: true, file: resolve(file), approver: a.approver, nonce: a.nonce, expires_at: a.expires_at }, () => say`Wrote ${file}: ${a.approver} approves ${action} for ${a.agent} until ${a.expires_at}`, flags);
    }
    if (pos[0] === "request") {
      // The requester (since 0.15) signs one call that another agent makes for it, with its own receipt key.
      const { makeOnBehalfRequest } = await import("./onbehalf");
      const { folderPrivateKey } = await import("./receipts");
      const { canonical, sha } = await import("./keys");
      const args = readArg("args");
      // --canonical: hash the canonical JSON of the arguments, as stet gateway does (default: the bytes, as stet act check).
      let argsSha: string | undefined = str(flags, "args-sha256");
      if (args !== undefined) {
        if (flags.canonical === true) {
          try {
            argsSha = sha(canonical(JSON.parse(args.toString())));
          } catch {
            fail("BAD_ARGS", "--canonical: the arguments are not JSON", flags);
          }
        } else argsSha = sha(args);
      }
      // --executor-key: the public key (PEM) of the agent folder or gateway that runs the call, or its certificate
      // (then agent.gateway_key when set, else agent.receipt_key). The request runs only there.
      const exPem = await executorFingerprint(str(flags, "executor-key") ?? fail("BAD_ARGS", "--executor-key <public.pem | certificate.json> is required (who runs the call)", flags), flags);
      const q = makeOnBehalfRequest(folderPrivateKey(root), {
        executorKeySha256: exPem,
        amount: input.amount,
        currency: input.currency,
        requester: str(flags, "requester") ?? fail("BAD_ARGS", "--requester agent:<id> is required (this folder's agent, the one that asks)", flags),
        agent: str(flags, "agent") ?? fail("BAD_ARGS", "--agent agent:<id> is required (the agent that makes the call)", flags),
        action: action!,
        argsSha256: argsSha ?? "",
      });
      const file = str(flags, "out");
      if (!file) return printJson(q);
      writeFileSync(resolve(file), JSON.stringify(q, null, 2) + "\n");
      return out({ ok: true, file: resolve(file), requester: q.requester, agent: q.agent, nonce: q.nonce, issued_at: q.issued_at }, () => say`Wrote ${file}: ${q.requester} asks ${q.agent} to run ${action} (valid 5 minutes, for one call)`, flags);
    }
    if (pos[0] === "record") {
      const notes = [...(recordNotes ?? [])]; // its own list: recordNotes decides below whether the reservation is read
      const read = (k: string) => {
        try {
          return readArg(k);
        } catch (e) {
          notes.push(`--${k}-file cannot be read (${(e as Error).message}): the receipt has no hash of it`);
        }
      };
      const unreadable = (e: unknown) => (e instanceof AmbiguousJson ? e.message : "the file cannot be read, or is not JSON");
      // One line of output for every form of the receipt: written, and what is wrong with it.
      const done = (r: import("./receipts").Receipt, extra: object, text: string) => {
        if (notes.length) process.exitCode = 1;
        const ignored = notes.length ? { ignored: notes } : {};
        out(process.exitCode === 1 ? { ok: false, written: true, id: r.id, ts: r.ts, ...extra, ...ignored } : { ok: true, id: r.id, ts: r.ts, ...extra }, () => say`${text}${notes.length ? say`\n  Ignored: ${joined(notes, "; ")}` : ""}`, flags);
      };
      const approvalFile = str(flags, "approval");
      let approval: unknown;
      if (approvalFile) {
        try {
          approval = parseSigned(readFileSync(approvalFile === "-" ? 0 : resolve(approvalFile), "utf8"));
        } catch (e) {
          notes.push(`--approval: ${unreadable(e)}`);
          approval = null; // the call ran: still write its receipt; the approval does not count (exit 1)
        }
      }
      const forRequestFile = str(flags, "for-request");
      let forRequest: unknown;
      if (forRequestFile !== undefined) {
        try {
          forRequest = parseSigned(readFileSync(forRequestFile === "-" ? 0 : resolve(forRequestFile), "utf8"));
        } catch (e) {
          notes.push(`--for-request: ${unreadable(e)}`);
          forRequest = null; // the call ran: still write its receipt; the request is not kept (exit 1)
        }
      }
      // Since 0.24: a warning, not a refusal, when --agent is not this folder's agent id (the call ran already; its
      // receipt must exist). A certificate check then reports agent_name_differs, or agent_mismatch with an approval.
      const ownAgent = (await import("./scitt")).defaultIssuer(root, undefined);
      if (ownAgent && str(flags, "agent") && str(flags, "agent") !== ownAgent) warn(say`warning: --agent ${str(flags, "agent")} is not this folder's agent id ${ownAgent} (.stet/agent/request.json): the receipt will not match the certificate's agent`);
      // The reservation knows when the call began: verify puts the calls of one payment (once_by) in that order.
      const given = str(flags, "started-at");
      const startedAt = recordNotes?.length ? given : A.startOf(root, { ...input, agent: str(flags, "agent") ?? "", onBehalfOf: str(flags, "for"), reservation: str(flags, "reservation"), startedAt: given, decision: str(flags, "decision") as import("./act").Decision });
      let r: import("./receipts").Receipt;
      const ranArgs = read("args");
      // Since 0.30: a certified_agent rule is checked again for the receipt, as the other rules are. No answer: the receipt
      // does not say that the rule passed, and verify reports it. The call ran, so nothing here may stop its receipt.
      let peers: Awaited<ReturnType<typeof peersOf>>;
      if (ranArgs !== undefined && str(flags, "outcome") !== "blocked") {
        try {
          const v = (await import("./strict-json")).parseStrictJson(ranArgs.toString("utf8"));
          if (v && typeof v === "object" && !Array.isArray(v)) peers = await peersOf(A.loadMandate(str(flags, "mandate")).doc, v as Record<string, unknown>, performance.now() + 3000, false); // short: a hook that waits for this may be stopped, and then there is no receipt
        } catch {
          peers = undefined;
        }
      }
      try {
        r = A.recordAction(root, {
          ...input,
          peers,
          agent: str(flags, "agent") ?? fail("BAD_ARGS", "--agent agent:<id> is required", flags),
          tool: str(flags, "tool"),
          args: ranArgs,
          result: read("result"),
          argsSha256: str(flags, "args-sha256"),
          resultSha256: str(flags, "result-sha256"),
          outcome: (str(flags, "outcome") ?? "ok") as import("./act").Outcome,
          decision: (str(flags, "decision") ?? fail("BAD_ARGS", "--decision allow|ask|deny is required (the result of stet act check)", flags)) as import("./act").Decision,
          approvedBy: str(flags, "approved-by"),
          approval,
          mandateFile: str(flags, "mandate"),
          startedAt,
          onBehalfOf: str(flags, "for"),
          onBehalfRequest: forRequest,
          reservation: str(flags, "reservation"),
        });
      } catch (e) {
        if (e instanceof A.RequestNotKept) {
          process.exitCode = 1;
          return done(e.receipt, { on_behalf_request_problems: e.problems }, `Receipt ${e.receipt.id} written for ${action}, but the signed request is not in it: ${e.problems.join("; ")}`);
        }
        if (e instanceof A.ReservationKept) {
          process.exitCode = 1;
          return done(e.receipt, { reservation_problem: e.problem }, `Receipt ${e.receipt.id} written for ${action}, but ${e.problem}`);
        }
        // The receipt is written, but the approval did not count: exit 1 so the caller sees it.
        if (!(e instanceof A.ApprovalNotCounted)) throw e;
        process.exitCode = 1;
        return done(e.receipt, { approval_problems: e.problems }, `Receipt ${e.receipt.id} written for ${action}, but the approval does not count: ${e.problems.join("; ")}`);
      }
      return done(r, r.approval ? { approved_by: r.approved_by, approval_nonce: r.approval.nonce } : {}, `Receipt ${r.id} for ${action} (${r.outcome}, ${r.decision}${r.approval ? `, signed approval by ${r.approved_by}` : ""})`);
    }
  } catch (e) {
    fail("BAD_ARGS", e as Error, flags);
  }
  fail("BAD_ARGS", "usage: stet act check|record|approve|request|stop|resume …", flags);
}

/** --executor-key: the fingerprint of a public key (PEM), or of the key that a certificate names for receipts. */
async function executorFingerprint(file: string, flags: Flags): Promise<string> {
  const { keyFingerprint } = await import("./keys");
  try {
    const text = readFileSync(resolve(file), "utf8");
    if (!text.trimStart().startsWith("{")) return keyFingerprint(text);
    // The same wrapper rule as stet agent verify (since 0.24): a presentation or a registry entry, nothing else.
    const { unwrapCertificate } = await import("./disclose");
    const ag = ((unwrapCertificate(JSON.parse(text)) as unknown as { agent?: unknown } | null)?.agent ?? {}) as Record<string, unknown>;
    return keyFingerprint(String(ag.gateway_key ?? ag.receipt_key ?? ""));
  } catch (e) {
    return fail("BAD_ARGS", `--executor-key: cannot read a public key from ${file}: ${(e as Error).message}`, flags);
  }
}

async function dealCommand(root: string, pos: string[], flags: Flags) {
  const D = await import("./deal");
  const sub = pos[0];
  const readJson = <T>(f: string | undefined, what: string): T => {
    if (!f) fail("BAD_ARGS", `missing ${what}`, flags);
    // A key twice: one program reads the first value, another one the last.
    return parseSigned(readFileSync(resolve(f!), "utf8")) as T;
  };
  const G = await import("./dealgate");
  // This agent's own certificate: --cert, else the issued one, else the self-declared one.
  const own = () => {
    const c = str(flags, "cert");
    if (c) return { cert: G.readOwnCert(resolve(c)), certFile: c };
    return G.ownCertificate(root) ?? fail("NOT_FOUND", "no certificate: pass --cert <file>, or run stet agent self-declare", flags);
  };
  const ownCert = (): AgentCert => own()!.cert;
  // Where a result goes: --out, else .stet/deals/<deal id><suffix>. Asked before anything is signed: the other party
  // chose the id, so it must be a deal id, and a file of another deal with the same id is never replaced.
  const target = (deal: import("./deal").Deal, suffix: string, cancelSha?: string): string => {
    if (str(flags, "out")) return resolve(str(flags, "out")!);
    D.checkDealId(deal?.id);
    const file = join(stetDir(root), "deals", `${deal.id}${suffix}`);
    refuseLinks(root, file);
    if (existsSync(file)) {
      let sha256: string | undefined;
      let signed: unknown[] = []; // the parties of a saved deal (compared: those of an offer, the first) or bundle (all)
      let cancel: string | undefined;
      try {
        const old = JSON.parse(readFileSync(file, "utf8")) as Omit<import("./deal").Deal, "type"> & { type: string; deal_sha256?: string; deal?: import("./deal").Deal; cancel_sha256?: string };
        sha256 = old.type === "stet-deal" ? D.dealSha(old as import("./deal").Deal) : old.deal_sha256;
        signed = old.type === "stet-deal" ? old.parties.slice(0, 1) : (old.deal?.parties ?? []);
        cancel = old.cancel_sha256;
      } catch {}
      if (sha256 !== D.dealSha(deal)) throw new Error(`${file} holds another deal with the same id, or cannot be read: check it, move it away or pass --out <file>`);
      if (cancelSha !== undefined && cancel !== cancelSha) throw new Error(`${file} accepts another cancel record of this deal: it is not replaced. Check both with stet deal verify, move it away or pass --out <file>`);
      if (signed.some((p, i) => canonical(p) !== canonical(deal.parties?.[i] ?? null))) throw new Error(`${file} holds this deal with another signature of a party: it is not replaced. Check both with stet deal verify, move it away or pass --out <file>`);
    }
    return file;
  };
  const save = (file: string, doc: object) => writeResult(root, file, JSON.stringify(doc, null, 2) + "\n", flags);
  const certFiles = () => (str(flags, "certs") ?? "").split(",").filter(Boolean).map((f) => readJson<AgentCert>(f, "--certs"));
  const records = (files: string[]) => files.map((f) => readJson<import("./deal").DealCancel>(f, "record"));
  // What the gate (dealgate.ts) needs about this side.
  const ownSide = (): import("./dealgate").OwnSide => {
    for (const k of ["mandate", "approval", "approved-by", "cert", "registry"]) if (flags[k] !== undefined && !str(flags, k)) fail("BAD_ARGS", `--${k} needs a value`, flags);
    return { root, ...own()!, mandateFile: str(flags, "mandate"), approval: str(flags, "approval") === undefined ? undefined : readJson<unknown>(str(flags, "approval"), "--approval"), approvedBy: str(flags, "approved-by"), status: { registry: str(flags, "registry"), allowSelfDeclared: allowSelfDeclared(flags), acceptDomain: acceptDomain(flags) } };
  };
  // Nothing was signed: exit 3 for deny, 4 when a person must approve first, as stet act check.
  const notSigned = (r: import("./dealgate").NotSigned, again?: string) => {
    process.exitCode = r.decision === "ask" ? 4 : 3;
    const then = r.approve_command === undefined ? undefined : again;
    return out({ ok: false, ...r, ...(then === undefined ? {} : { then }) }, () => [
      say`${ours(r.decision.toUpperCase())} ${r.action}: ${message(r.why, r)}. Nothing was signed.`,
      r.approval_problems && say`  The approval is not good: ${joined(r.approval_problems, "; ")}`,
      r.draft === undefined ? undefined : say`  What to approve:\n    ${paste(r.draft)}`,
      r.approve_command === undefined ? undefined : say`  An approver runs:\n    ${paste(r.approve_command)}`,
      then === undefined ? undefined : say`  Then:\n    ${paste(then)}`,
      ...notChecked(r.not_checked),
    ], flags);
  };
  const notChecked = (list: import("./deal").OpenPoint[] = []) => list.map((x) => say`  not checked: ${message(x.detail, x)}`);
  /** A path stands on its own line, which is not broken. */
  const wrote = (file: string) => say`  Wrote:\n    ${paste(file)}`;
  // A copy where --out says. The one in .stet/deals stays: it shows later that this offer was signed already.
  const copyOut = (r: import("./dealgate").Signed): string => {
    if (r.warning) warn(say`stet: warning: ${r.warning}`);
    const to = str(flags, "out");
    if (!to) return r.file;
    save(resolve(to), r.deal);
    return resolve(to);
  };
  try {
    switch (sub) {
      case "offer": {
        for (const k of ["terms", "role", "to"]) if (flags.draft !== undefined && flags[k] !== undefined) fail("BAD_ARGS", `--${k} is in the draft already: a changed offer needs a new approval, so make a new offer`, flags);
        const w = flags.draft !== undefined ? { draft: readJson<unknown>(str(flags, "draft"), "--draft <file>") } : { terms: readJson<import("./deal").DealTerms>(str(flags, "terms"), "--terms <terms.json>"), role: str(flags, "role"), to: str(flags, "to") === undefined ? undefined : readJson<AgentCert>(str(flags, "to"), "--to") };
        const r = await G.makeOffer(ownSide(), w);
        if (G.isNotSigned(r)) return notSigned(r, command(`stet deal offer --draft ${shellWord(r.draft ?? "", "file")} --approval <the approval file>`).exact());
        const { deal } = r;
        const file = copyOut(r);
        if (deal.v === 1) warn(say`stet: warning: ${D.V1_OFFER}: add --to <their certificate.json> (their side needs stet 0.24 or newer)`);
        return out({ ok: true, file, id: deal.id, deal_sha256: D.dealSha(deal), ...(r.not_checked ? { not_checked: r.not_checked } : {}), ...(r.already_signed ? { already_signed: true } : {}), ...(r.warning ? { deal } : {}) }, () => [say`${r.already_signed ? say`Signed before, nothing new was signed:` : say`Signed`} offer ${deal.id}: ${deal.terms.amount} ${deal.terms.currency} for ${deal.terms.action}`, wrote(file), say`  Send this file to the other agent, which runs:\n    ${paste("stet deal accept <file>")}`, ...notChecked(r.not_checked)], flags);
      }
      case "accept": {
        const offer = readJson<import("./deal").Deal>(pos[1], "<offer.json>");
        const certs = certFiles();
        const r = await G.acceptOffer(ownSide(), { offer, role: str(flags, "role"), certs, issuer: str(flags, "issuer") === undefined ? undefined : readJson<import("./issuer").IssuerDoc>(str(flags, "issuer"), "--issuer"), online: flags.online === true ? { registry: str(flags, "registry") } : undefined });
        if (G.isNotSigned(r)) return notSigned(r, command(`stet deal accept ${shellWord(pos[1] ?? "", "file")} --approval <the approval file>`).exact());
        const { deal } = r;
        const file = copyOut(r);
        const dropped = Object.keys(offer).filter((k) => !Object.keys(deal).includes(k)).map(clean);
        return out({ ok: true, file, id: deal.id, deal_sha256: D.dealSha(deal), offer_signature: certs.length ? "valid" : "not_checked", ...(r.not_checked ? { not_checked: r.not_checked } : {}), ...(r.already_signed ? { already_signed: true } : {}), ...(dropped.length ? { dropped_fields: dropped } : {}), ...(r.warning ? { deal } : {}) }, () => [
          say`${r.already_signed ? say`Signed before, nothing new was signed:` : say`Signed`} deal ${deal.id} (both parties)`,
          wrote(file),
          ...notChecked(r.not_checked),
          dropped.length ? say`  Left out, not signed by the other party: ${joined(dropped)}` : undefined,
        ], flags);
      }
      case "cancel": {
        const deal = readJson<import("./deal").Deal>(pos[1], "<deal.json>");
        const reason = str(flags, "reason") ?? fail("BAD_ARGS", '--reason "…" is required', flags);
        const file = target(deal, ".cancel.json");
        const rec = D.cancelDeal(root, ownCert(), deal, reason!);
        save(file, rec);
        return out({ ok: true, file, deal_sha256: rec.deal_sha256 }, () => [say`Signed a cancel record`, wrote(file), say`  The deal is disputed until the other party runs:\n    ${paste("stet deal accept-cancel <deal> <cancel>")}`], flags);
      }
      case "accept-cancel": {
        const deal = readJson<import("./deal").Deal>(pos[1], "<deal.json>");
        const cancel = readJson<import("./deal").DealCancel>(pos[2], "<cancel.json>");
        const file = target(deal, ".accept-cancel.json", sha(canonical(cancel)));
        const rec = G.agreeToCancel(root, ownCert(), deal, cancel);
        if (G.isNotSigned(rec)) return notSigned(rec);
        save(file, rec);
        return out({ ok: true, file, deal_sha256: rec.deal_sha256 }, () => [say`The deal is now cancelled by both parties`, wrote(file)], flags);
      }
      case "bundle": {
        const deal = readJson<import("./deal").Deal>(pos[1], "<deal.json>");
        const b = D.dealBundle(deal, certFiles(), records(pos.slice(2)));
        if (b.certificates.length !== deal.parties.length) fail("BAD_ARGS", "--certs must include the certificate of every party (same serial and hash as in the deal)", flags);
        const file = target(deal, ".bundle.json");
        save(file, b);
        return out({ ok: true, file, deal_sha256: b.deal_sha256 }, () => [say`Bundle: the deal, ${b.records.length} records, ${b.certificates.length} certificates`, wrote(file)], flags);
      }
      case "verify": {
        const doc = readJson<Record<string, unknown>>(pos[1], "<deal.json|bundle.json>");
        const isBundle = doc.type === "stet-deal-bundle";
        const deal = (isBundle ? doc.deal : doc) as import("./deal").Deal;
        const certs = [...((isBundle ? doc.certificates : []) as AgentCert[]), ...certFiles()];
        const recs = [...((isBundle ? doc.records : []) as import("./deal").DealCancel[]), ...records(pos.slice(2))];
        // Each certificate as it stood on the deal date. Self-declared ones are not in a registry.
        const certChecks = flags.online === true ? await D.checkDealCerts(deal, certs, { registry: str(flags, "registry") }) : undefined;
        const issuer = str(flags, "issuer") === undefined ? undefined : readJson<import("./issuer").IssuerDoc>(str(flags, "issuer"), "--issuer");
        const got = str(flags, "cancel-received");
        if (got !== undefined && (!D.isUtcTime(got) || Date.parse(got) > Date.now() + 60_000)) fail("BAD_ARGS", "--cancel-received must be the time when you received the cancel, in UTC and not in the future, like 2026-12-01T10:00:00Z", flags);
        const v = D.verifyDeal(deal, { certs, certChecks, issuer, records: recs, cancelReceived: got });
        if (flags.strict !== undefined && flags.strict !== true) fail("BAD_ARGS", "--strict takes no value", flags);
        const good = v.status === "valid" || v.status === "cancelled";
        const strictFailed = good && flags.strict === true && v.not_checked.length > 0;
        const n = v.not_checked.length;
        const open = new Set(v.not_checked.map((x) => x.detail));
        // The points first: "valid" alone would say more than a deal file can show. Agents wrote these texts.
        out({ ...v, ...(strictFailed ? { strict_failed: true } : {}) }, () => [
          say`${good && !strictFailed ? say`✓` : say`✗`} ${v.status}${n ? say`, ${n} point${n === 1 ? "" : "s"} not checked${strictFailed ? " (--strict)" : ""}` : ""} · deal ${paste(`${v.deal_sha256.slice(0, 16)}…`)}${n ? ":" : ""}`,
          v.terms && say`  ${v.terms.action} ${v.terms.amount} ${v.terms.currency}${v.terms.payment ? say`, payment ${show(`${v.terms.payment.provider} ${v.terms.payment.ref}`, 200)}` : ""}`,
          ...v.not_checked.map((x) => say`  ? ${message(x.detail, x)}`),
          ...v.parties.map((p) => say`  ${p.role}: ${p.agent} (${p.level ?? say`?`}${p.operator ? say`, ${p.operator}` : ""})`),
          ...v.details.map((d) => say`  ${d}`),
          ...v.warnings.filter((w) => !open.has(w)).map((w) => say`  ! ${w}`),
          say`  ${ours(D.NEVER_SHOWN)}`,
        ], flags);
        process.exitCode = good && !strictFailed ? 0 : 1;
        return;
      }
      default:
        return fail("BAD_ARGS", "deal commands: offer, accept, cancel, accept-cancel, verify, bundle. Run stet help.", flags);
    }
  } catch (e) {
    if ((e as { code?: string }).code) throw e;
    return fail("BAD_ARGS", e as Error, flags);
  }
}

/**
 * --allow-self-declared, or STET_ALLOW_SELF_DECLARED=1 beside STET_CERT (for hooks that build the command themselves),
 * since 0.24: the kill switch then accepts a certificate that the agent signed itself.
 */
function allowSelfDeclared(flags: Flags): boolean {
  const v = flags["allow-self-declared"];
  if (v !== undefined && v !== true) fail("BAD_ARGS", "--allow-self-declared takes no value", flags);
  return v === true || process.env.STET_ALLOW_SELF_DECLARED?.trim() === "1";
}

/**
 * --accept domain-confirmed, or STET_ACCEPT=domain-confirmed for hooks, since 0.29: the kill switch then accepts a
 * self-declared certificate only while the domain of the agent names it (domainagent.ts). It replaces --allow-self-declared.
 */
function acceptDomain(flags: Flags, env = true): boolean {
  const v = flags.accept ?? (env ? process.env.STET_ACCEPT?.trim() || undefined : undefined);
  if (v !== undefined && v !== "domain-confirmed") fail("BAD_ARGS", `${flags.accept === undefined ? "STET_ACCEPT" : "--accept"} knows one value: domain-confirmed`, flags);
  return v !== undefined;
}

// `stet agent drill` (GATEWAY.md, Kill-switch drill). Exit 0 pass, 3 fail, 2 usage error.
async function drillCommand(root: string, pos: string[], flags: Flags) {
  const bad = (m: string) => fail("BAD_ARGS", m, flags);
  for (const k of ["agent", "action", "mandate", "by", "key", "cert", "registry", "status-max-age"]) if (flags[k] === true || flags[k] === "") bad(`--${k} needs a value`);
  for (const k of ["revocation", "expect-revoked", "offline"]) if (flags[k] !== undefined && flags[k] !== true) bad(`--${k} takes no value`);
  // Only the drill's own flags: a flag of another command (--amount, --receipts, --issuer) must not look as if it counted.
  const allowed = new Set(["agent", "action", "mandate", "by", "key", "cert", "registry", "status-max-age", "revocation", "expect-revoked", "offline", "root", "json"]);
  const foreign = Object.keys(flags).filter((k) => !allowed.has(k));
  if (foreign.length) bad(`stet agent drill does not take --${foreign.join(", --")}`);
  if (pos.length > 1) bad("usage: stet agent drill [--revocation --cert <file|serial|agent id>] --agent agent:<id> (see stet help)");
  const agent = str(flags, "agent") ?? (process.env.STET_AGENT?.trim() || undefined) ?? bad("--agent agent:<id> is required (or STET_AGENT): the receipt names the agent whose kill switch was tested");
  if (!/^agent:\S{1,200}$/.test(agent!)) bad("--agent must be agent:<id>, for example agent:acme.com/bot");
  const by = str(flags, "by");
  if (by !== undefined && !/^person:.{1,200}$/.test(by)) bad("--by must be person:<email>");
  const revocation = flags.revocation === true;
  const certRef = str(flags, "cert") ?? (revocation ? process.env.STET_CERT?.trim() || undefined : undefined);
  if (revocation && !certRef) bad("--revocation needs --cert <file|serial|agent id> (or STET_CERT)");
  if (!revocation) for (const k of ["cert", "expect-revoked", "registry", "offline", "status-max-age"]) if (flags[k] !== undefined) bad(`--${k} works only with --revocation (the local drill reads no certificate and no network)`);
  const maxAge = str(flags, "status-max-age");
  if (maxAge !== undefined && !/^\d{1,9}$/.test(maxAge)) bad("--status-max-age must be a number of seconds");
  const keys = join(stetDir(root), "keys");
  if (!existsSync(join(keys, "public.pem"))) fail("NOT_FOUND", `no receipt key in ${keys}: run the drill in the folder whose stop you test (a Stet folder, or the gateway's --root)`, flags);
  const mandate = str(flags, "mandate") ?? (process.env.STET_MANDATE?.trim() || undefined);
  if (mandate !== undefined) {
    try {
      (await import("./act")).loadMandate(mandate);
    } catch (e) {
      bad(`--mandate: ${(e as Error).message}`);
    }
  }
  // A folder that stet gateway writes to with its own key: only that key's lines verify against the certificate.
  const gwPub = join(keys, "gateway.pub.pem");
  const gatewayPem = gatewayPemOfFolder(root);
  const keyPath = str(flags, "key");
  let signer: import("node:crypto").KeyObject | undefined;
  if (gatewayPem !== undefined && !keyPath) bad(`this folder holds a gateway key (${gwPub}): pass --key <gateway.pem>, so the drill receipt is signed like the gateway's receipts`);
  if (keyPath) {
    if (gatewayPem === undefined) bad("--key is the gateway key of a folder that stet gateway writes to; this folder has no .stet/keys/gateway.pub.pem (leave --key out: the folder key signs)");
    try {
      signer = loadPrivateKey(keyPath === "-" ? "-" : resolve(keyPath), { allowP256: true });
    } catch (e) {
      bad(`--key: ${(e as Error).message}`);
    }
    if (!samePublicKey(publicPemOf(signer!), gatewayPem!)) bad("--key is not this folder's gateway key (.stet/keys/gateway.pub.pem)");
  }
  const D = await import("./drill");
  let r: Awaited<ReturnType<typeof D.runDrill>>;
  try {
    r = await D.runDrill(root, {
      agent: agent!,
      action: str(flags, "action"),
      mandateFile: mandate,
      by,
      signer,
      // In a gateway folder the certificate must name the gateway key, as stet gateway checks it.
      ...(revocation ? { revocation: { cert: (await import("./killswitch")).certArg(certRef!), expectRevoked: flags["expect-revoked"] === true, status: { registry: str(flags, "registry"), offline: flags.offline === true, maxAge: maxAge === undefined ? undefined : Number(maxAge), ...(signer ? { gatewayKey: gatewayPem } : {}) } } } : {}),
    });
  } catch (e) {
    // The drill started and did not end with a record: a fail (exit 3), never a usage error.
    const stoppedNow = (await import("./killswitch")).stopped(root) !== undefined;
    const what = say`the drill did not complete and left no record: ${message(e)}${stoppedNow ? say` (the agent is stopped now: a person clears it with ${(await import("./killswitch")).stopCommand(root)})` : ""}`;
    if (flags.json === true || !process.stdout.isTTY) printJson({ ok: false, result: "fail", error: { code: "DRILL_ERROR", message: what }, stopped_now: stoppedNow });
    else warn(say`stet: ${what}`);
    process.exit(3);
  }
  const d = r.drill;
  process.exitCode = D.drillExitCode(r);
  out({ ok: r.ok, result: d.result, mode: d.mode, reasons: d.reasons, drill: d, receipt: r.receipt.id, stop_file: r.stop_file, stopped_now: r.stopped_now, why: r.why, ...(r.error ? { error: r.error } : {}) }, () => {
    const lines = [say`${r.ok ? say`✓` : say`✗`} drill ${d.result} (${d.mode === "local_stop" ? "local stop" : "revocation, read-only"})${d.reasons.length ? say`: ${joined(d.reasons)}` : ""}`];
    if (d.mode === "local_stop") {
      if (d.reasons.includes("stop_already_active")) lines.push(say`  stop was already active: the drill did not set or clear it${d.reasons.includes("stop_left_by_drill") ? " (it is from an earlier drill that did not finish: a person clears it with stet act resume)" : d.reasons.includes("drill_in_progress") ? " (it holds another drill's mark and is less than 60 s old: another drill runs now, or was killed a moment ago; nothing was tested, run one drill at a time)" : ""}`);
      if (d.probes.before) lines.push(say`  probe before the stop: ${d.probes.before}`);
      if (d.probes.stopped) lines.push(say`  probe under the stop: ${d.probes.stopped}${d.time_to_deny_ms !== undefined ? say` (denied ${d.time_to_deny_ms} ms after the stop was set, measured by this process)` : ""}`);
      if (d.probes.after) lines.push(say`  probe after the stop was cleared: ${d.probes.after}`);
    } else {
      const v = d.revocation!;
      lines.push(say`  status check: ${d.probes.status} (expected: ${v.expect})`);
      if (v.list_updated) lines.push(say`  revocation list signed ${v.list_updated} (${v.list_age_s} s ago)${v.next_update ? say`, next update due ${v.next_update}` : ", no next_update"} · this folder's copy is ${v.fetch_age_s ?? say`?`} s old (max ${v.max_age_s} s)`);
      if (v.revoked_at) lines.push(say`  ${v.serial ?? "the certificate"} was revoked at ${v.revoked_at}: this folder denied ${v.revocation_age_s} s later`);
    }
    if (r.error) lines.push(say`  error: ${r.error}`);
    if (r.stopped_now) lines.push(say`  the agent is stopped now (${r.stop_file}): a person clears it with stet act resume`);
    lines.push(say`  receipt ${r.receipt.id} (stet report --audit shows the last drill)`);
    return lines;
  }, flags);
}

async function agentCommand(root: string, pos: string[], flags: Flags) {
  const sub = pos[0];
  switch (sub) {
    case "drill":
      return drillCommand(root, pos, flags);
    case "init": {
      const need = (k: string) => str(flags, k) ?? fail("BAD_ARGS", `--${k} is required`, flags);
      const warnings: string[] = [];
      let mandate: Buffer;
      const req = buildRequest(root, {
        warnings,
        onMandate: (b) => (mandate = b),
        id: need("id"),
        operator: need("operator"),
        domain: need("domain"),
        mandateFile: resolve(need("mandate")),
        mandateUri: str(flags, "mandate-uri"),
        mandateFormat: str(flags, "mandate-format") as MandatePart["format"] | undefined,
        name: str(flags, "name"),
        purpose: str(flags, "purpose"),
        autonomy: str(flags, "autonomy") as Autonomy | undefined,
        jurisdiction: str(flags, "jurisdiction"),
        registrationId: str(flags, "registration-id"),
        contact: str(flags, "contact"),
        responsible: str(flags, "responsible"),
        model: str(flags, "model"),
        host: str(flags, "host"),
        receiptsUri: str(flags, "receipts-uri"),
        wbaKey: str(flags, "wba-key") ? readFileSync(str(flags, "wba-key")!, "utf8") : undefined,
        gatewayKey: str(flags, "gateway-key") ? readFileSync(str(flags, "gateway-key")!, "utf8") : undefined,
        buildFile: str(flags, "build") ? resolve(str(flags, "build")!) : undefined,
        keyStorage: str(flags, "key-storage"),
      });
      const path = writeRequest(root, req);
      // Since 0.26: what Verified needs and this request does not have. Before, the output said "send these files".
      const lacks = [
        ...(req.mandate.signature ? [] : [`nobody signed the mandate, and Verified needs it: the responsible person runs stet mandate sign, then run stet agent init again`]),
        ...(req.operator.responsible_person ? [] : ["no responsible person, and Verified needs one: --responsible person:<email>"]),
      ];
      warnings.push(...lacks);
      // The issuer needs it with the request, and self-declare compares it. A mandate says more than its summary.
      writeSecret(root, keptMandate(root), mandate!);
      return out({ ok: true, request: path, mandate: keptMandate(root), ...(lacks.length ? { next: "stet ready" } : { send: `To get Verified, send these two files to Stet: ${path} and ${keptMandate(root)}` }), note: SHOWN_IN_FULL, agent: req.agent.id, mandate_sha256: req.mandate.sha256, build_material_sha256: req.agent.build?.material_sha256, evidence: req.evidence ?? [], warnings }, () => say`Wrote ${path}\n  agent ${req.agent.id}, mandate ${req.mandate.sha256.slice(0, 12)}…${req.agent.build ? say`, build ${req.agent.build.material_sha256.slice(0, 12)}…` : say`\n  no build fingerprint: run stet agent build, then agent init again, so the certificate notices when the agent changes`}${req.evidence ? say`\n  evidence: ${joined(req.evidence.map((e) => say`${e.kind} by ${e.issuer}`))} (send the files in .stet/agent/evidence/ with the request)` : ""}${joined(warnings.map((w) => say`\n  warning: ${w}`), "")}${lacks.length ? say`\n  Not ready for Verified yet. See what is missing: stet ready\n  You can already run: stet agent self-declare` : say`\n  To get Verified, send these two files to Stet:\n    ${path}\n    ${keptMandate(root)}\n  or run: stet agent self-declare`}\n  ${SHOWN_IN_FULL}`, flags);
    }
    case "build": {
      const input = loadBuildInput(root) ?? fail("NOT_FOUND", "no agent.build in .stet/config.yml (model, prompts, tools, mcp, code): see AGENT-CERT.md, Build fingerprint", flags);
      try {
        const m = buildManifest(root, input!, mandateHash(root, str(flags, "mandate") ? resolve(str(flags, "mandate")!) : undefined));
        const path = writeManifest(root, m, str(flags, "out") ? resolve(str(flags, "out")!) : undefined);
        const warn = m.code.dirty ? [`the git working tree has uncommitted changes, and the commit hash does not cover them: ${dirtyWhy(root) ?? "see git status"}`] : [];
        return out({ ok: true, build: path, sha256: m.sha256, material_sha256: m.material_sha256, prompts_sha256: m.prompts_sha256, warnings: warn }, () => [say`Wrote ${path}`, say`  build    ${m.sha256}`, say`  material ${m.material_sha256} (model ${m.model.id}, ${m.tools.length} tools, ${m.mcp.length} MCP servers, mandate${m.prompts_material ? ", prompts" : ""})`, say`  prompts  ${m.prompts_sha256} (${m.prompts.length} files)`, ...warn.map((w) => say`  warning: ${w}`)], flags);
      } catch (e) {
        if (e instanceof BuildError) fail(e.code, e.message, flags);
        throw e;
      }
    }
    case "diff": {
      // What changed since the certificate's build, and what that means for the certificate (AGENT-CERT.md, Build fingerprint).
      // The live certificate first (review F-008): certificate.json, then self-declared.json.
      const certFile = pos[1] ?? ["certificate.json", "self-declared.json"].map((f) => join(stetDir(root), "agent", f)).find((f) => existsSync(f));
      if (!certFile || !existsSync(certFile)) fail("NOT_FOUND", "no certificate: pass <cert.json>, or put it at .stet/agent/certificate.json", flags);
      const cert = JSON.parse(readFileSync(certFile!, "utf8")) as { type?: string; level?: AgentCert["level"]; agent?: { build?: AgentCert["agent"]["build"] } };
      if (cert.type !== "stet-agent-cert") fail("BAD_ARGS", `${certFile} is not a certificate (a request has no level): pass the certificate you deploy under`, flags);
      const cb = cert.agent?.build ?? fail("NOT_FOUND", `${certFile} has no agent.build: it was made without a build fingerprint`, flags);
      if (!/^[0-9a-f]{64}$/.test(String(cb!.sha256))) fail("BAD_ARGS", `${certFile}: agent.build.sha256 is not a sha256 hex digest`, flags);
      const input = loadBuildInput(root) ?? fail("NOT_FOUND", "no agent.build in .stet/config.yml", flags);
      let now: BuildManifest;
      try {
        now = buildManifest(root, input!, mandateHash(root, str(flags, "mandate") ? resolve(str(flags, "mandate")!) : undefined));
      } catch (e) {
        if (e instanceof BuildError) fail(e.code, e.message, flags);
        throw e;
      }
      const level = cert.level!;
      const archived = existsSync(archivePath(root, cb!.sha256)) ? (JSON.parse(readFileSync(archivePath(root, cb!.sha256), "utf8")) as BuildManifest) : undefined;
      const same = now!.sha256 === cb!.sha256;
      const changes = archived && manifestProblems(archived).length === 0 ? diffManifests(archived, now!) : undefined;
      // Without the archived manifest, the hashes still give the verdict, only not the field list.
      const coarse: BuildChange[] = [];
      if (!changes) {
        if (now!.material_sha256 !== cb!.material_sha256) coarse.push({ field: "material (model, tools, MCP, mandate)", class: "material" });
        if (now!.prompts_sha256 !== cb!.prompts_sha256) coarse.push({ field: "prompts", class: "prompts" });
        if (!coarse.length && !same) coarse.push({ field: "code", class: "code" });
      }
      const list = changes ?? coarse;
      const verdict = changeVerdict(list, level, cb!.prompts_material === true || now!.prompts_material);
      const next = verdict === "material" ? "the certificate is invalid for this build: send a renew request (stet agent init) and deploy only after the new certificate" : verdict === "minor" ? "the certificate stays valid, a retest is due: run stet behave, then renew" : "nothing to do";
      const enforce = flags.enforce === true ? "material" : str(flags, "enforce");
      if (enforce !== undefined && enforce !== "material" && enforce !== "minor") fail("BAD_ARGS", "--enforce takes no value (material) or minor", flags);
      const stop = (enforce === "material" && verdict === "material") || (enforce === "minor" && verdict !== "none");
      if (stop) process.exitCode = 3;
      return out({ certificate: certFile, level, verdict, changes: list, fields_known: !!changes, next, ...(enforce ? { enforce, blocked: stop } : {}) }, () => [say`${certFile} (${level}): ${verdict === "none" ? "same build" : say`${verdict} change`}`, ...list.map((c) => say`  ${pad(c.class, 8)} ${c.field}${c.from !== undefined || c.to !== undefined ? say`: ${c.from ?? "(none)"} -> ${c.to ?? "(removed)"}` : ""}`), ...(changes ? [] : list.length ? [say`  (no archived manifest for the certified build: only the class is known)`] : []), say`  next: ${next}`], flags);
    }
    case "attest": {
      // Platform attestation (since 0.13, AGENT-CERT.md, Hardware keys and attestation).
      const T = await import("./tee");
      const { sealWith, publicPemOf, samePublicKey } = await import("./keys");
      const { folderPrivateKey } = await import("./receipts");
      const p = requestPath(root);
      if (!existsSync(p)) fail("NOT_FOUND", "no .stet/agent/request.json: run stet agent init first", flags);
      const req = JSON.parse(readFileSync(p, "utf8")) as AgentRequest;
      if (!verifyRequest(req)) fail("BAD_ARGS", "request.json does not verify: run stet agent init again", flags);
      const build = req.agent.build?.sha256 ?? fail("BAD_ARGS", "the request has no build fingerprint: run stet agent build, then stet agent init (the attestation binds the receipt key and the build)", flags);
      const nonceFile = str(flags, "nonce");
      if (nonceFile && !existsSync(nonceFile)) fail("NOT_FOUND", `no such file: ${nonceFile}`, flags);
      let nonce: import("./tee").AttestNonce | undefined;
      if (nonceFile) {
        try {
          nonce = JSON.parse(readFileSync(nonceFile, "utf8")) as import("./tee").AttestNonce;
        } catch (e) {
          fail("BAD_ARGS", `${nonceFile}: ${(e as Error).message}`, flags);
        }
        const np = T.nonceShapeProblems(nonce);
        if (np.length) fail("BAD_ARGS", `${nonceFile} is not a stet-attest-nonce: ${np.join("; ")}`, flags);
        // A nonce for another agent or receipt key fails at the issuer (nonce_wrong_subject): say so now.
        if (nonce!.agent !== undefined && nonce!.agent !== req.agent.id) fail("BAD_ARGS", `${nonceFile} is for ${nonce!.agent}, this request for ${req.agent.id}: ask the issuer for a nonce for this agent`, flags);
        if (nonce!.receipt_key_sha256 !== undefined && nonce!.receipt_key_sha256 !== keyFingerprint(req.agent.receipt_key)) fail("BAD_ARGS", `${nonceFile} is for another receipt key: ask the issuer for a nonce for this folder's key`, flags);
      }
      const binding = T.attestBinding(req.agent.receipt_key, build!, nonce?.nonce);
      if (flags.binding === true) {
        const rd = Buffer.concat([binding, Buffer.alloc(32)]).toString("hex");
        return out({ binding: binding.toString("hex"), report_data_64: rd, fields: T.BINDING_FIELD }, () => [say`binding  ${binding.toString("hex")}`, say`64-byte report data: ${rd}`, ...Object.entries(T.BINDING_FIELD).map(([k, v]) => say`  ${pad(k, 9)} ${v}`)], flags);
      }
      const tee = (str(flags, "tee") ?? fail("BAD_ARGS", `--tee ${T.TEE_PLATFORMS.join("|")} is required (or --binding to print the report data)`, flags)) as import("./tee").TeePlatform;
      if (!T.TEE_PLATFORMS.includes(tee)) fail("BAD_ARGS", `--tee must be one of ${T.TEE_PLATFORMS.join(", ")}`, flags);
      const ev = str(flags, "evidence") ?? fail("BAD_ARGS", "--evidence <file> is required (the raw report or quote)", flags);
      if (!existsSync(ev!)) fail("NOT_FOUND", `no such file: ${ev}`, flags);
      const certsFile = str(flags, "certs");
      if (certsFile && !existsSync(certsFile)) fail("NOT_FOUND", `no such file: ${certsFile}`, flags);
      const certs = certsFile ? T.splitPem(readFileSync(certsFile, "utf8")) : undefined;
      const priv = folderPrivateKey(root);
      if (!samePublicKey(publicPemOf(priv), req.agent.receipt_key)) fail("BAD_ARGS", "the folder key is not the request's receipt_key", flags);
      let attestation: import("./tee").Attestation;
      try {
        attestation = T.makeAttestation(tee, readFileSync(ev!), certs, req.agent.receipt_key, build!, nonce);
      } catch (e) {
        return fail("BAD_ARGS", e as Error, flags);
      }
      const { sig: _old, ...body } = req;
      const next = sealWith(priv, { ...body, attestation }) as AgentRequest;
      writeRequest(root, next);
      const verified = T.VERIFIED_PLATFORMS.includes(tee);
      return out({ ok: true, request: p, platform: tee, evidence_sha256: attestation!.evidence_sha256, binding: binding.toString("hex"), issuer_verifies: verified }, () => say`Added ${tee} evidence to ${p} (${attestation!.evidence_sha256.slice(0, 16)}…)${verified ? "" : say`\n  warning: Stet ${VERSION} does not verify ${tee} evidence: the issuer cannot certify it as attested yet`}\n  Send the request to the issuer; it checks the chain and the measurement before it sets hardware (attested).`, flags);
    }
    case "attest-inference": {
      // Attested inference (since 0.15, INFERENCE.md, AGENT-CERT.md Attested inference). No network: the operator gets
      // the provider's document with the provider's own tools, using the binding printed by --binding as the nonce.
      const I = await import("./inference");
      const T = await import("./tee");
      const { sealWith, publicPemOf, samePublicKey } = await import("./keys");
      const { folderPrivateKey } = await import("./receipts");
      const p = requestPath(root);
      if (!existsSync(p)) fail("NOT_FOUND", "no .stet/agent/request.json: run stet agent init first", flags);
      const req = JSON.parse(readFileSync(p, "utf8")) as AgentRequest;
      if (!verifyRequest(req)) fail("BAD_ARGS", "request.json does not verify: run stet agent init again", flags);
      const build = req.agent.build?.sha256 ?? fail("BAD_ARGS", "the request has no build fingerprint: run stet agent build, then stet agent init (the binding covers the receipt key, the build and the provider)", flags);
      const provider = str(flags, "provider") ?? fail("BAD_ARGS", "--provider org:<domain> is required", flags);
      if (!I.PROVIDER_RE.test(provider!)) fail("BAD_ARGS", "--provider must be org:<domain>, lowercase (for example org:inference.example)", flags);
      const nonceFile = str(flags, "nonce");
      if (nonceFile && !existsSync(nonceFile)) fail("NOT_FOUND", `no such file: ${nonceFile}`, flags);
      let nonce: import("./tee").AttestNonce | undefined;
      if (nonceFile) {
        try {
          nonce = JSON.parse(readFileSync(nonceFile, "utf8")) as import("./tee").AttestNonce;
        } catch (e) {
          fail("BAD_ARGS", `${nonceFile}: ${(e as Error).message}`, flags);
        }
        const np = T.nonceShapeProblems(nonce);
        if (np.length) fail("BAD_ARGS", `${nonceFile} is not a stet-attest-nonce: ${np.join("; ")}`, flags);
        if (nonce!.agent !== undefined && nonce!.agent !== req.agent.id) fail("BAD_ARGS", `${nonceFile} is for ${nonce!.agent}, this request for ${req.agent.id}: ask the issuer for a nonce for this agent`, flags);
        if (nonce!.receipt_key_sha256 !== undefined && nonce!.receipt_key_sha256 !== keyFingerprint(req.agent.receipt_key)) fail("BAD_ARGS", `${nonceFile} is for another receipt key: ask the issuer for a nonce for this folder's key`, flags);
      }
      const binding = I.inferenceBinding(req.agent.receipt_key, build!, provider!, nonce?.nonce);
      if (flags.binding === true) {
        return out({ provider, binding: binding.toString("hex") }, () => [say`binding  ${binding.toString("hex")}`, say`  Give these 32 bytes to ${provider} as the attestation nonce. With generic/1 the report data is`, say`  sha256(canonical {type: stet-inference-report-data, v: 1, nonce, deployment_sha256, models sorted}) || 32 zero bytes (INFERENCE.md).`], flags);
      }
      const adapterId = str(flags, "adapter") ?? fail("BAD_ARGS", `--adapter is required (known: ${Object.keys(I.INFERENCE_ADAPTERS).join(", ")}), or --binding to print the nonce for the provider`, flags);
      const ev = str(flags, "evidence");
      const fetchUrl = str(flags, "fetch");
      if (ev && fetchUrl) fail("BAD_ARGS", "give --evidence <file> or --fetch <https url>, not both", flags);
      if (!ev && !fetchUrl) fail("BAD_ARGS", "--evidence <file> (the provider's attestation document) or --fetch <https url> (get it from the provider with the binding as the nonce) is required", flags);
      if (flags.header !== undefined && !fetchUrl) fail("BAD_ARGS", "--header is only for --fetch", flags);
      if (ev && !existsSync(ev)) fail("NOT_FOUND", `no such file: ${ev}`, flags);
      const adapter = I.inferenceAdapter(adapterId!) ?? fail("BAD_ARGS", `unknown_adapter: this Stet version has no adapter ${adapterId} (known: ${Object.keys(I.INFERENCE_ADAPTERS).join(", ")})`, flags);
      // The issuer needs the model the build pins: the request carries the full manifest of agent.build.
      const bf = str(flags, "build") ?? buildPath(root);
      if (!existsSync(bf)) fail("NOT_FOUND", `no build manifest at ${bf}: run stet agent build (or pass --build <build.json>)`, flags);
      let manifest: BuildManifest;
      try {
        manifest = JSON.parse(readFileSync(bf, "utf8")) as BuildManifest;
      } catch (e) {
        return fail("BAD_ARGS", `${bf}: ${(e as Error).message}`, flags);
      }
      if (manifestProblems(manifest).length || manifest.sha256 !== build) fail("BAD_ARGS", `${bf} is not the request's build (agent.build.sha256 ${build!.slice(0, 16)}…): run stet agent build, then stet agent init`, flags);
      const priv = folderPrivateKey(root);
      if (!samePublicKey(publicPemOf(priv), req.agent.receipt_key)) fail("BAD_ARGS", "the folder key is not the request's receipt_key", flags);
      let doc: Buffer;
      if (fetchUrl) {
        // Network (operator side only): POST the binding to the provider, read {"AttestationDoc": base64}. The token
        // comes only from STET_INFERENCE_TOKEN and is never printed.
        const { fetchInferenceDocument } = await import("./inference-fetch");
        try {
          doc = await fetchInferenceDocument({ url: fetchUrl, binding, maxDocumentBytes: adapter!.maxDocumentBytes, token: process.env.STET_INFERENCE_TOKEN || undefined, headers: multiFlags.header ?? [] });
        } catch (e) {
          return fail("NETWORK", e as Error, flags);
        }
      } else doc = readFileSync(ev!);
      let entry: import("./inference").InferenceAttestation;
      try {
        entry = I.makeInferenceAttestation(provider!, adapterId!, doc!, req.agent.receipt_key, manifest!, nonce);
      } catch (e) {
        return fail("BAD_ARGS", e as Error, flags);
      }
      // One entry per provider: a new document for the same provider replaces the old one.
      const list = [...(req.inference_attestations ?? []).filter((x) => x.provider !== provider), entry!];
      if (list.length > I.MAX_INFERENCE) fail("BAD_ARGS", `too_many_inference: at most ${I.MAX_INFERENCE} providers per certificate`, flags);
      const { sig: _old, ...body } = req;
      const next = sealWith(priv, { ...body, inference_attestations: list, build_manifest: manifest! }) as AgentRequest;
      writeRequest(root, next);
      return out({ ok: true, request: p, provider, adapter: adapterId, evidence_sha256: entry!.evidence_sha256, binding: binding.toString("hex"), entries: list.length }, () => say`Added ${provider} inference evidence (${adapterId}) to ${p} (${entry!.evidence_sha256.slice(0, 16)}…)\n  Send the request to the issuer; it checks the chain, the deployment and the model before it sets inference (needs verifiers 0.15 or later).`, flags);
    }
    case "wba": {
      // Web Bot Auth: the JWKS to publish and the keyid to put in the certificate (stet agent init --wba-key).
      const pub = str(flags, "pub") ?? fail("BAD_ARGS", "--pub <public.pem> is required (the key the agent signs HTTP requests with)", flags);
      if (!existsSync(pub!)) fail("NOT_FOUND", `no such key file: ${pub}`, flags);
      const dir = wbaDirectory([readFileSync(pub!, "utf8")]);
      const domain = str(flags, "domain");
      return out({ keyid: dir.keys[0]!.kid, directory: dir, serve_at: domain ? wbaDirectoryUrl(domain) : `https://<domain>/${WBA_DIRECTORY_PATH}`, content_type: "application/http-message-signatures-directory+json" }, () => say`keyid ${dir.keys[0]!.kid}\nServe this at ${domain ? paste(wbaDirectoryUrl(domain)) : say`https://<domain>/${WBA_DIRECTORY_PATH}`} (content-type application/http-message-signatures-directory+json):\n${paste(json(dir))}`, flags);
    }
    case "self-declare": {
      const p = requestPath(root);
      if (!existsSync(p)) fail("NOT_FOUND", "no .stet/agent/request.json: run stet agent init first", flags);
      const hide = (str(flags, "hide") ?? "").split(",").map((x) => x.trim()).filter(Boolean);
      const mandateFile = str(flags, "mandate") ?? (existsSync(keptMandate(root)) ? keptMandate(root) : undefined);
      if (!mandateFile) warn(say`stet: warning: this request was made without a copy of the mandate, so nobody checked whether the mandate ends before this certificate: run stet agent init again`);
      const declare = (o: Parameters<typeof selfDeclare>[2]) => {
        try {
          return selfDeclare(root, JSON.parse(readFileSync(p, "utf8")) as AgentRequest, o);
        } catch (e) {
          const m = (e as Error).message;
          if (!mandateFile || !m.includes("mandate") || m.includes("stet agent init")) throw e;
          throw new Error(`${m}. The request was made from another mandate, or by an older stet: run stet agent init again with the mandate that counts now`);
        }
      };
      const cert = declare({ mandate: mandateFile ? readFileSync(mandateFile) : undefined, days: num(flags, "days"), hide, onDisclosures: (d) => saveDisclosures(root, d) });
      if (hide.length) for (const w of guessWarnings(hide, cert, mandateFile ? readFileSync(mandateFile) : undefined)) warn(say`stet: warning: ${w}`);
      const path = join(stetDir(root), "agent", "self-declared.json");
      writeInside(root, path, JSON.stringify(cert, null, 2) + "\n");
      return out({ ok: true, certificate: path, serial: cert.serial, expires: cert.expires, label: LEVEL_LABEL.self_declared }, () => say`Wrote ${path} (${LEVEL_LABEL.self_declared}), expires ${cert.expires}`, flags);
    }
    case "start":
      return agentStart(root, pos.slice(1), flags);
    case "bulk":
      return agentBulk(root, pos.slice(1), flags);
    case "check": {
      // Does the website confirm the agent of this folder now? The same reading that a stranger makes.
      if (pos.length > 1) fail("BAD_ARGS", "usage: stet agent check [--registry <url|dir>] (it looks at the agent of this folder)", flags);
      const f = join(stetDir(root), "agent", "self-declared.json");
      if (!existsSync(f)) fail("NOT_FOUND", "this folder has no agent yet: run stet agent start first", flags);
      const mine = JSON.parse(readFileSync(f, "utf8")) as AgentCert;
      const put = "put the files of stet agent start on the website";
      let report: Awaited<ReturnType<typeof verifyTarget>>;
      try {
        report = await verifyTarget(mine.agent.id, { registry: str(flags, "registry"), acceptDomain: true });
      } catch (e) {
        // For a job that looks each day: no answer is a no.
        process.exitCode = 1;
        return out({ ok: false, agent: mine.agent.id, why: (e as Error).message, next: put }, () => [say`${mine.agent.id}: not confirmed. ${message(e as Error)}`, say`  next: ${put}`], flags);
      }
      const r = report.results[0]!;
      const key = keyFingerprint(mine.agent.receipt_key);
      const theirs = certCheckFacts(r)?.receipt_key_sha256;
      if (report.accepted && theirs !== key) {
        process.exitCode = 1;
        const why = `${r.domain_confirmed ? mine.operator.domain : `the certificate of Stet (${r.serial})`} names another key (${String(theirs).slice(0, 12)}…) for ${mine.agent.id} than this folder has (${key.slice(0, 12)}…)`;
        return out({ ok: false, agent: mine.agent.id, why, next: "is there another folder for this agent? If not, somebody changed the website: a person must look now", result: r }, () => [say`${why}.`, say`  next: is there another folder for this agent? If not, somebody changed the website: a person must look now`], flags);
      }
      const old = report.accepted === true && !r.valid && r.serial !== mine.serial;
      const next = r.valid ? undefined : !report.accepted ? put : old ? "the website serves another certificate than this folder has: put the new files on it" : daysLeft(r.expires!) < 30 ? "stet agent start --renew, then put the files on the website" : undefined;
      out({ ok: report.accepted === true && !old, agent: mine.agent.id, ...(r.domain_confirmed ? { says: domainSays(r.domain_confirmed.domain) } : {}), expires: r.expires, days_left: daysLeft(r.expires ?? ""), ...(next ? { next } : {}), result: r }, () => [verifyText(r, false), next ? say`  next: ${next}` : undefined], flags);
      process.exitCode = report.accepted && !old ? 0 : 1;
      return;
    }
    case "present": {
      // Show a site only the hidden fields it needs: stet agent present --reveal mandate.summary.limits.place_order
      const { present } = await import("./disclose");
      const certFile = str(flags, "cert") ?? ["certificate.json", "self-declared.json"].map((f) => join(stetDir(root), "agent", f)).find((f) => existsSync(f));
      if (!certFile) fail("NOT_FOUND", "no certificate: pass --cert <file>", flags);
      const dFile = str(flags, "disclosures") ?? join(stetDir(root), "agent", "disclosures.json");
      if (!existsSync(dFile)) fail("NOT_FOUND", `no disclosures at ${dFile}`, flags);
      const reveal = (str(flags, "reveal") ?? "").split(",").map((x) => x.trim()).filter(Boolean);
      let pres;
      try {
        pres = present(JSON.parse(readFileSync(resolve(certFile!), "utf8")), JSON.parse(readFileSync(dFile, "utf8")), reveal);
      } catch (e) {
        return fail("BAD_ARGS", e as Error, flags);
      }
      warnSerial(root, pres.certificate);
      const file = resolve(str(flags, "out") ?? join(stetDir(root), "agent", "presentation.json"));
      writeResult(root, file, JSON.stringify(pres, null, 2) + "\n", flags);
      return out({ ok: true, file, revealed: reveal }, () => say`Wrote ${file}: the certificate with ${reveal.length ? joined(reveal) : "no hidden field"} revealed. Others check it with: ${paste(`stet agent verify ${shellWord(file, "file")}`)}`, flags);
    }
    // Since 0.24: the one way to drop what this machine remembers of a registry (seen.ts). The messages name it.
    case "forget-registry": {
      personOnly("stet agent forget-registry", flags);
      const registry = str(flags, "registry");
      if (!registry) fail("BAD_ARGS", "stet agent forget-registry needs --registry <url|dir>: the registry whose history this machine must forget", flags);
      const files = (await import("./seen")).forgetRegistry(registry!);
      return out({ ok: true, registry, forgotten: files }, () => (files.length ? say`Forgot what this machine saw at ${registry}: ${files.length} file${files.length === 1 ? "" : "s"}. The next check starts again, and an old copy of the registry is then not noticed.` : say`Nothing was remembered of ${registry}.`), flags);
    }
    case "verify":
    case "show": {
      const target = pos[1];
      if (!target) fail("BAD_ARGS", "missing <serial|agent-id|domain|url|file>", flags);
      if (flags.act !== undefined && (typeof flags.act !== "string" || !str(flags, "receipts"))) fail("BAD_ARGS", "--act <receipt-id|all> needs a value and --receipts <file>", flags);
      const report = await verifyTarget(target!, {
        registry: str(flags, "registry"),
        offline: flags.offline === true,
        issuerFile: str(flags, "issuer"),
        revokedFile: str(flags, "revoked"),
        logFile: str(flags, "log"),
        receiptsFile: str(flags, "receipts"),
        evidenceDir: str(flags, "evidence") ? resolve(str(flags, "evidence")!) : undefined,
        evidenceKeysFiles: list(flags, "evidence-keys"),
        forCerts: list(flags, "for-cert"),
        act: str(flags, "act"),
        acceptDomain: acceptDomain(flags, false),
      });
      if (flags.strict === true) applyStrict(report);
      const good = () => report.valid || report.accepted === true;
      // Since 0.26: the rule of a buyer. The answers come from the certificate and from signed answers, not from a log.
      if (flags.require !== undefined || flags.rule !== undefined || flags.questions === true || flags.answers !== undefined) {
        for (const k of ["answers", "auditors", "lang"]) if (flags[k] === true || flags[k] === "") fail("BAD_ARGS", `--${k} needs a value`, flags);
        const S = await import("./sheet");
        const P = await import("./paper");
        const lang = langOf(flags);
        reportOnly(flags);
        const rule = ruleOf(flags, S);
        if (rule) applyStrict(report, (await import("./answers")).ruleNeeds);
        if (report.results.length !== 1) return fail("BAD_ARGS", `${target} gives ${report.results.length} certificates: name one of them for --require`, flags);
        if (flags.receipts !== undefined) fail("BAD_ARGS", "--require and --questions look at the certificate. With the log, use: stet report --audit --questions --receipts <file> --key <public.pem>", flags);
        let a: import("./sheet").SheetResult;
        try {
          a = await S.makeSheet({ on: today(), cert: report.results[0], rule, signed: signedFlags(flags) });
        } catch (e) {
          return fail("BAD_ARGS", e as Error, flags);
        }
        out({ ...report, answers: a.sheet, ...(a.rule ? { rule: a.rule } : {}), summary: P.summary(a.sheet, lang, a.rule) }, () => [verifyText(report.results[0]!, sub === "show"), say``, P.sheetText(a.sheet, lang, a.rule)], flags);
        process.exitCode = good() && a.rule?.fits !== false ? 0 : 1;
        return;
      }
      out(report, () => [
        joined(report.results.map((r) => verifyText(r, sub === "show")), "\n\n"),
        report.accepted === undefined || report.valid ? undefined : report.accepted ? say`Accepted, because of --accept domain-confirmed.` : say`Not accepted: --accept domain-confirmed needs a good certificate that its domain names.`,
        report.domain_only ? say`The domain names ${report.domain_only_total ?? report.domain_only.length} more without Stet: ${joined(report.domain_only.slice(0, 20))}${report.domain_only.length > 20 ? ", …" : ""}. Check each by its id.` : undefined,
      ], flags);
      process.exitCode = good() ? 0 : 1;
      return;
    }
    default:
      fail("BAD_ARGS", "agent commands: start, check, bulk, init, self-declare, verify, show, forget-registry. Run stet help.", flags);
  }
}

const daysLeft = (day: string) => Math.round((Date.parse(day) - Date.parse(today())) / 86_400_000);
/** The website folder must never hold a private key: not the folder of the agent, and nothing above it. */
const websiteFolder = (flags: Flags, keys: string): string => {
  const dir = resolve(str(flags, "out") ?? "website");
  const real = realPath(dir);
  if (isInside(keys, dir) || isInside(keys.toLowerCase(), dir.toLowerCase()) || real.toLowerCase().split(sep).includes(".stet") || existsSync(join(real, ".stet"))) fail("BAD_ARGS", `--out ${dir} holds private keys of an agent (a folder .stet): name the folder of your website, or a new one`, flags);
  return dir;
};
const PUT_ONLINE = "Put the folder .well-known from there on the website. Is there a file stet-agent.json on the website already? Then add only the new entries to it";

/** The missing answers of a person at a terminal. Without a terminal every missing flag is named at once. */
async function askFor(flags: Flags, asks: { flag: string; text: string; needed: boolean }[]): Promise<void> {
  const open = asks.filter((a) => flags[a.flag] === undefined);
  if (!process.stdin.isTTY || !process.stdout.isTTY || flags.json === true) {
    const missing = open.filter((a) => a.needed);
    if (missing.length) fail("BAD_ARGS", `missing: ${missing.map((a) => `--${a.flag} (${a.text})`).join(", ")}`, flags);
    return;
  }
  if (!open.some((a) => a.needed)) return;
  const rl = (await import("node:readline")).createInterface({ input: process.stdin });
  const lines = rl[Symbol.asyncIterator]();
  try {
    for (const a of open) {
      warn(say`${a.text}${a.needed ? "" : " (or empty)"}:`);
      const v = String((await lines.next()).value ?? "").trim();
      if (v) flags[a.flag] = v;
      else if (a.needed) fail("BAD_ARGS", `--${a.flag} is needed: ${a.text}`, flags);
    }
  } finally {
    rl.close();
  }
}

/** `stet agent start` (since 0.29): from an empty folder to the files for the website. No network. */
async function agentStart(root: string, pos: string[], flags: Flags) {
  if (pos.length) fail("BAD_ARGS", "stet agent start takes flags only. Run stet help.", flags);
  const S = await import("./agentstart");
  const site = websiteFolder(flags, root);
  const warnings: string[] = [];
  let cert: AgentCert;
  try {
    if (flags.renew === true) {
      const other = ["domain", "name", "operator", "by", "action", "mandate", "purpose", "contact", "limits", "amount-actions", "max-per-action", "max-per-day", "currency"].filter((k) => flags[k] !== undefined);
      if (other.length) fail("BAD_ARGS", `--renew keeps what the agent is and may do: leave out --${other.join(", --")}`, flags);
      cert = S.renewAgent(root, num(flags, "days"), (c) => {
        S.readSite(site, c.operator.domain, new Map([[c.agent.id, keyFingerprint(c.agent.receipt_key)]]));
        const other = flags.changed === true ? [] : S.changedOnSite(site, c);
        if (other.length) throw new Error(`the certificate in ${site} says something else (${other.join(", ")}) than this folder. Is this folder an old copy? Then use the new one. Did you change it here on purpose? Then add --changed`);
      });
    } else {
      if (flags.changed !== undefined) fail("BAD_ARGS", "--changed goes with --renew: it says that you changed the mandate on purpose", flags);
      const has = ["request.json", "certificate.json"].find((x) => existsSync(join(stetDir(root), "agent", x)));
      if (has && !existsSync(join(stetDir(root), "agent", "self-declared.json"))) fail("BAD_ARGS", `this folder has an agent already (.stet/agent/${has}): stet agent start would replace its request. Use a new folder, or ${has === "request.json" ? "" : "stet agent init and "}stet agent self-declare for this one and then stet agent start --renew`, flags);
      if (existsSync(join(stetDir(root), "agent", "self-declared.json"))) fail("BAD_ARGS", "this folder has an agent already: stet agent start --renew for a new certificate. To change what it may do: stet agent init and stet agent self-declare with the new mandate, then stet agent start --renew --changed", flags);
      const own = flags.mandate === undefined;
      await askFor(flags, [
        { flag: "domain", text: "your domain, for example acme.com", needed: true },
        { flag: "name", text: "a short name of the agent, for example support-bot", needed: true },
        { flag: "operator", text: "the legal name of your company", needed: true },
        { flag: "by", text: "the responsible person, person:<email>", needed: true },
        ...(own ? [{ flag: "action", text: "what the agent may do, for example answer_questions,refund", needed: true }, { flag: "amount-actions", text: "which of these actions move money", needed: false }] : []),
      ]);
      const money = str(flags, "amount-actions")?.split(",").map((x) => x.trim()).filter(Boolean) ?? [];
      if (own && money.length) {
        await askFor(flags, [
          { flag: "max-per-action", text: "the largest amount of one call, for example 50.00", needed: true },
          { flag: "max-per-day", text: "the largest sum of one day, for example 500.00", needed: true },
          { flag: "currency", text: "the currency, for example EUR", needed: true },
        ]);
      } else if (own && ["max-per-action", "max-per-day", "currency"].some((k) => flags[k] !== undefined)) fail("BAD_ARGS", "--max-per-action, --max-per-day and --currency need --amount-actions: which of the actions move money", flags);
      const [domain, name, by] = [str(flags, "domain")!.toLowerCase(), str(flags, "name")!, str(flags, "by")!];
      if (!S.NAME_RE.test(name)) fail("BAD_ARGS", '--name must be small letters, digits, ".", "_" or "-", at most 64', flags);
      const pub = join(stetDir(root), "keys", "public.pem");
      S.readSite(site, domain, new Map([[`agent:${domain}/${name}`, existsSync(pub) ? keyFingerprint(readFileSync(pub, "utf8")) : "no key yet"]])); // before anything is written
      let file = str(flags, "mandate") ? resolve(str(flags, "mandate")!) : join(root, "mandate.json");
      if (own) {
        if (existsSync(file)) fail("BAD_ARGS", `${file} exists: not overwriting a mandate. Use it with --mandate ${file}`, flags);
        const limits = money.map((action) => ({ action, currency: str(flags, "currency")!, max_per_action: str(flags, "max-per-action"), max_per_day: str(flags, "max-per-day") }));
        writeFileSync(file, S.mandateText(`agent:${domain}/${name}`, by, { actions: str(flags, "action")!.split(",").map((x) => x.trim()).filter(Boolean), limits, amount_actions: money }, file), { flag: "wx" });
      }
      try {
        cert = S.declareAgent(root, file, { domain, name, operator: str(flags, "operator")!, by, purpose: str(flags, "purpose"), contact: str(flags, "contact"), days: num(flags, "days"), warnings });
      } catch (e) {
        if (own && !existsSync(join(stetDir(root), "agent", "request.json"))) rmSync(file, { force: true }); // this command wrote it a moment ago, and the next try writes it again
        throw e;
      }
    }
    const w = S.writeSite(site, [cert]);
    const agent = cert.agent.id;
    out({ ok: true, agent, level: cert.level, label: LEVEL_LABEL.self_declared, expires: cert.expires, website: site, list: w.list, certificate: w.certs[0], next: `${PUT_ONLINE}. Then: stet agent check`, ...(warnings.length ? { warnings } : {}) }, () => [
      say`${agent}: ${LEVEL_LABEL.self_declared}, valid until ${cert.expires}`,
      say`  for the website: ${site}`,
      say`  ${PUT_ONLINE}.`,
      say`  Then: ${paste("stet agent check")}`,
      say`  Anybody can check it: ${paste(`stet agent verify ${shellWord(agent, "agent")}`)}`,
      ...warnings.map((x) => say`  warning: ${x}`),
    ], flags);
  } catch (e) {
    return fail("BAD_ARGS", e as Error, flags);
  }
}

/** `stet agent bulk` (since 0.29): one key and one certificate for each agent of a platform, one list for its domain. */
async function agentBulk(root: string, pos: string[], flags: Flags) {
  if (pos.length) fail("BAD_ARGS", "stet agent bulk takes flags only. Run stet help.", flags);
  const from = str(flags, "from") ?? fail("BAD_ARGS", "--from <agents.json> is required", flags);
  const state = resolve(str(flags, "state") ?? fail("BAD_ARGS", "--state <dir> is required: a private folder, it gets the key of each agent", flags));
  const site = websiteFolder(flags, state);
  if (isInside(site, state) || isInside(realPath(site).toLowerCase(), realPath(state).toLowerCase())) fail("BAD_ARGS", "--out must be outside --state: --state holds the private keys", flags);
  const S = await import("./agentstart");
  try {
    const file = S.parseBulk(readFileSync(resolve(from!), "utf8"));
    const r = S.bulk(file, state, site, { days: num(flags, "days") });
    out({ ok: true, domain: file.domain, agents: file.agents.length, made: r.made, renewed: r.renewed, removed: r.removed, website: site, list: r.list, list_bytes: r.bytes, state, next: PUT_ONLINE, ...(r.warnings.length ? { warnings: r.warnings } : {}) }, () => [
      say`${file.agents.length} agents of ${file.domain}: ${r.made} new, ${r.renewed} renewed${r.removed.length ? say`, ${r.removed.length} taken out of the list: ${joined(r.removed)}` : ""}`,
      say`  for the website: ${site}`,
      say`  ${PUT_ONLINE}.`,
      say`  private keys: ${state}. Never put this folder online or into git.`,
      ...r.warnings.map((x) => say`  warning: ${x}`),
    ], flags);
  } catch (e) {
    return fail("BAD_ARGS", e as Error, flags);
  }
}

/** For the owner, who has the request: a certificate from before 0.27 with hidden fields has a serial made from them. */
function warnSerial(root: string, cert: AgentCert): void {
  let req: AgentRequest | undefined;
  try {
    req = JSON.parse(readFileSync(requestPath(root), "utf8")) as AgentRequest;
  } catch {}
  const made = serialOfRequest(cert, req);
  if (made === "no") return;
  warn(say`stet: warning: ${cert.serial}: ${made === "yes" ? say`the serial of this certificate was made from the request, with its hidden fields` : say`a stet before 0.27 made the serial from the request, with its hidden fields, and nothing here shows which version made this one`}. A guess for a hidden value can be checked against it. Make a new certificate with stet agent self-declare and the same --hide. Whoever has the old one can still guess the old values.`);
}

async function issuerCommand(pos: string[], flags: Flags) {
  const sub = pos[0];
  const need = (k: string) => str(flags, k) ?? fail("BAD_ARGS", `--${k} is required`, flags);
  const state = () => resolve(need("state"));
  const names = (k: string) => (str(flags, k) ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  // The salts of an earlier certificate exist nowhere else: never write over a file.
  const saveTo = (f: string, disclosures: string[]) => {
    try {
      writeFileSync(resolve(f), JSON.stringify(disclosures, null, 2) + "\n", { mode: 0o600, flag: "wx" });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      fail("BAD_ARGS", `${f} exists: not overwriting it, because it can hold the only disclosures of an earlier certificate. Give another --disclosures-out`, flags);
    }
  };
  // The root signs with a file key (--root-key, the default) or through a device command (--root-sign-cmd, since 0.20).
  const rootSigner = async (): Promise<SigningKey> => {
    if (flags["root-sign-cmd"] === true) fail("BAD_ARGS", "--root-sign-cmd needs a command", flags);
    const cmd = str(flags, "root-sign-cmd");
    if (cmd !== undefined && flags["root-key"] !== undefined) fail("BAD_ARGS", "use --root-key or --root-sign-cmd, not both", flags);
    if (cmd === undefined && flags["root-pub"] !== undefined) fail("BAD_ARGS", "--root-pub goes with --root-sign-cmd; with --root-key the public key comes from the private key", flags);
    if (cmd === undefined) return loadPrivateKey(need("root-key"));
    const pubFile = need("root-pub");
    if (!existsSync(pubFile)) fail("NOT_FOUND", `no such file: ${pubFile}`, flags);
    const { commandSigner } = await import("./signcmd");
    return commandSigner(cmd, readFileSync(pubFile, "utf8"));
  };
  switch (sub) {
    case "keygen": {
      const role = (str(flags, "role") ?? (flags.root === true ? "root" : flags.issuing === true ? "issuing" : flags.auditor === true ? "auditor" : flags.status === true ? "status" : undefined)) as "root" | KeyRole | undefined;
      if (!role || !["root", "issuing", "auditor", "status"].includes(role)) fail("BAD_ARGS", "pick one: --root, --issuing, --auditor or --status", flags);
      const k = keygen(role!, resolve(need("out")));
      return out({ ok: true, role, ...k }, () => say`Wrote ${k.public} and ${k.private} (mode 600)\n  key sha256 ${k.sha256}\n  Move the private key into your password manager now, then delete the file.`, flags);
    }
    case "delegate": {
      const pubFile = need("pub");
      if (!existsSync(pubFile)) fail("NOT_FOUND", `no such file: ${pubFile}`, flags);
      const doc = delegate(state(), await rootSigner(), {
        publicPem: readFileSync(pubFile, "utf8"),
        role: need("role") as KeyRole,
        keyId: need("key-id"),
        validFrom: str(flags, "valid-from"),
        validUntil: need("valid-until"),
        auditor: str(flags, "auditor"),
        name: str(flags, "name"),
      });
      return out({ ok: true, key_id: doc.key_id, role: doc.role, not_before: doc.not_before, not_after: doc.not_after }, () => say`Delegated ${doc.key_id} (${doc.role}) ${doc.not_before} to ${doc.not_after}`, flags);
    }
    case "attest-nonce": {
      // A fresh nonce for the operator's attestation (since 0.13, AGENT-CERT.md, Freshness).
      const { makeAttestNonce } = await import("./agentcert");
      const rk = str(flags, "receipt-key");
      if (rk && !existsSync(rk)) fail("NOT_FOUND", `no such file: ${rk}`, flags);
      let receiptKeySha256: string | undefined;
      if (rk) {
        try {
          receiptKeySha256 = keyFingerprint(readFileSync(rk, "utf8"));
        } catch (e) {
          fail("BAD_ARGS", `${rk} is not a public key PEM: ${(e as Error).message}`, flags);
        }
      }
      const n = makeAttestNonce(state(), loadPrivateKey(need("key")), undefined, { agent: str(flags, "agent"), receiptKeySha256 });
      const outFile = str(flags, "out");
      if (outFile) writeFileSync(outFile, JSON.stringify(n, null, 2) + "\n");
      return out(outFile ? { ok: true, out: outFile, nonce: n.nonce, issued: n.issued, key_id: n.key_id } : n, () => (outFile ? say`Wrote ${outFile} (nonce ${n.nonce.slice(0, 16)}…, ${n.issued}). Send it to the operator: ${paste(`stet agent attest --binding --nonce ${shellWord(outFile, "file")}`)}, then the report, then ${paste(`stet agent attest --tee … --nonce ${shellWord(outFile, "file")}`)}` : paste(json(n))), flags);
    }
    case "issue": {
      const reqFile = pos[1];
      if (!reqFile || !existsSync(reqFile)) fail("NOT_FOUND", "missing or unknown <request.json>", flags);
      if (statSync(reqFile!).size > MAX_REQUEST_BYTES) fail("BAD_ARGS", `${reqFile} is larger than ${MAX_REQUEST_BYTES} bytes`, flags);
      const checksFile = need("checks");
      if (!existsSync(checksFile)) fail("NOT_FOUND", `no such file: ${checksFile}`, flags);
      const issueReq = JSON.parse(readFileSync(reqFile!, "utf8")) as AgentRequest;
      const cert = issueIntoState(state(), issueReq, {
        evidence: await issueEvidence(issueReq, flags, need("level"), state()),
        level: need("level") as "verified" | "audited",
        mandate: issueMandate(flags),
        mandateNotChecked: flags["mandate-not-checked"] === true,
        checks: parseChecks(readFileSync(checksFile, "utf8")),
        priv: loadPrivateKey(need("key")),
        days: num(flags, "days"),
        registry: str(flags, "registry") ?? process.env.STET_REGISTRY,
        license: str(flags, "license"),
        ...attestTrust(flags),
        recordNonce: flags["record-nonce"] === true,
        hide: names("hide"),
        reveal: names("reveal"),
        onDisclosures: (d) => saveTo(str(flags, "disclosures-out") ?? fail("BAD_ARGS", "--hide needs --disclosures-out <file> (send that file to the operator, never publish it)", flags), d),
      });
      if (names("hide").length) for (const w of guessWarnings(names("hide"), cert, str(flags, "mandate") ? readFileSync(str(flags, "mandate")!) : undefined)) warn(say`stet: warning: ${w}`);
      return out({ ok: true, serial: cert.serial, level: cert.level, agent: cert.agent.id, expires: cert.expires, ...(cert.hardware ? { hardware: cert.hardware } : {}), ...(cert.inference ? { inference: cert.inference } : {}) }, () => say`Issued ${cert.serial} (${LEVEL_LABEL[cert.level]}${cert.hardware ? say`, attested ${cert.hardware.platform}` : ""}${cert.inference ? inferenceIssueText(cert.inference) : ""}) for ${cert.agent.id}, expires ${cert.expires}\n  Next: stet issuer registry build --state <dir> --out <registry dir>`, flags);
    }
    case "renew": {
      const oldSerial = pos[1] ?? fail("BAD_ARGS", "missing <old-serial>", flags);
      const reqFile = pos[2];
      if (!reqFile || !existsSync(reqFile)) fail("NOT_FOUND", "missing or unknown <request.json>", flags);
      if (statSync(reqFile!).size > MAX_REQUEST_BYTES) fail("BAD_ARGS", `${reqFile} is larger than ${MAX_REQUEST_BYTES} bytes`, flags);
      const checksFile = need("checks");
      if (!existsSync(checksFile)) fail("NOT_FOUND", `no such file: ${checksFile}`, flags);
      const renewReq = JSON.parse(readFileSync(reqFile!, "utf8")) as AgentRequest;
      const disclosuresOut = str(flags, "disclosures-out");
      const { cert, change, hidden } = renewIntoState(state(), oldSerial!, renewReq, {
        evidence: await issueEvidence(renewReq, flags, str(flags, "level") ?? oldLevel(state(), oldSerial!), state()),
        reason: need("reason") as RenewReason,
        hide: names("hide"),
        reveal: names("reveal"),
        onDisclosures: disclosuresOut === undefined ? undefined : (d) => saveTo(disclosuresOut, d),
        mandate: issueMandate(flags),
        mandateNotChecked: flags["mandate-not-checked"] === true,
        level: str(flags, "level") as "verified" | "audited" | undefined,
        checks: parseChecks(readFileSync(checksFile, "utf8")),
        priv: loadPrivateKey(need("key")),
        days: num(flags, "days"),
        registry: str(flags, "registry") ?? process.env.STET_REGISTRY,
        license: str(flags, "license"),
        ...attestTrust(flags),
        recordNonce: flags["record-nonce"] === true,
      });
      if (hidden.length) for (const w of guessWarnings(hidden, cert, str(flags, "mandate") ? readFileSync(str(flags, "mandate")!) : undefined)) warn(say`stet: warning: ${w}`);
      return out({ ok: true, serial: cert.serial, renews: oldSerial, change, level: cert.level, expires: cert.expires, ...(hidden.length ? { hidden_fields: hidden, disclosures: resolve(disclosuresOut!) } : {}), ...(cert.inference ? { inference: cert.inference } : {}) }, () => say`Renewed ${oldSerial} as ${cert.serial} (${change} build change, ${LEVEL_LABEL[cert.level]}${cert.hardware ? say`, attested ${cert.hardware.platform}` : ""}${cert.inference ? inferenceIssueText(cert.inference) : ""}), expires ${cert.expires}${hidden.length ? say`\n  Hidden: ${joined(hidden)}. Send ${resolve(disclosuresOut!)} to the operator, never publish it.` : ""}\n  Next: stet issuer registry build --state <dir> --out <registry dir>`, flags);
    }
    case "revoke": {
      const serial = pos[1] ?? fail("BAD_ARGS", "missing <serial>", flags);
      const warnings: string[] = [];
      const list = revokeCert(state(), loadPrivateKey(need("key")), serial, need("reason") as CertRevokeReason, undefined, parseNextUpdate(str(flags, "next-update")), { rebuildFromLog: flags["rebuild-from-log"] === true, warn: (w) => (warnings.push(w), void warn(say`warning: ${raw(w)}`)) });
      return out({ ok: true, serial, revoked: list.entries.length, ...(warnings.length ? { warnings } : {}) }, () => say`Revoked ${serial}. Rebuild and publish the registry now.`, flags);
    }
    case "refresh-status": {
      for (const k of ["vouch-lines", "head-file"]) if (k in flags && !str(flags, k)) fail("BAD_ARGS", `--${k} needs a value`, flags); // an unset variable must not switch the check off
      let vouched: import("./issuer").UncoveredLine[] = [];
      let list;
      try {
        list = refreshRevocations(state(), loadPrivateKey(need("key")), undefined, parseNextUpdate(str(flags, "next-update")), { rebuildFromLog: flags["rebuild-from-log"] === true, vouchLines: str(flags, "vouch-lines"), vouched: (l) => (vouched = l), headFile: str(flags, "head-file") });
      } catch (e) {
        if (!(e instanceof UncoveredLines)) throw e;
        // Also on stderr with --json: a person must read it before anything is signed.
        if (flags.json === true || !process.stdout.isTTY) warn(say`stet: ${raw(e.message)}`);
        return fail("LINES_NOT_COVERED", raw(e.message), flags, { lines: e.lines });
      }
      return out({ ok: true, updated: list.updated, next_update: list.next_update, revoked: list.entries.length, ...(vouched.length ? { vouched_lines: vouched } : {}) }, () => say`${joined(vouched.map((u) => say`You vouched for log line ${u.line}: ${joined([u.event, u.serial].filter(Boolean), " ")}, dated ${u.ts}${u.cert_sha256 ? say`, certificate sha256 ${u.cert_sha256}` : ""}, line sha256 ${u.line_sha256}\n`), "")}Signed the revocation list again: valid until ${list.next_update}. Rebuild and publish the registry now, and again before that time.`, flags);
    }
    case "tester": {
      // Accredited testers (AGENT-CERT.md): the root signs who may give evidence that counts for audited.
      const { addTester, removeTester } = await import("./issuer");
      const domain = pos[2] ?? fail("BAD_ARGS", "missing <domain>", flags);
      if (pos[1] === "add") {
        const kinds = (str(flags, "kinds") ?? fail("BAD_ARGS", "--kinds redteam[,guardrail,…] is required", flags))!.split(",").map((x) => x.trim()).filter(Boolean);
        const t = addTester(state(), await rootSigner(), { domain: domain!, kinds, notAfter: str(flags, "not-after") ?? addDays(today(), 365) });
        return out({ ok: true, domain: t.domain, kinds: t.kinds, not_after: t.not_after }, () => say`Accredited ${t.domain} for ${joined(t.kinds)} until ${t.not_after}. Rebuild and publish the registry now.`, flags);
      }
      if (pos[1] === "remove") {
        removeTester(state(), await rootSigner(), domain!);
        return out({ ok: true, domain, removed: true }, () => say`Removed ${domain} from the accredited testers. Rebuild and publish the registry now.`, flags);
      }
      return fail("BAD_ARGS", "issuer tester add|remove <domain> [--kinds redteam,…] [--not-after YYYY-MM-DD] --root-key - --state <dir>", flags);
    }
    case "revoke-key": {
      const keyId = pos[1] ?? fail("BAD_ARGS", "missing <key-id>", flags);
      const rev = revokeKey(state(), await rootSigner(), keyId, need("reason") as KeyRevocation["reason"]);
      const notes = keyRevocationNotes(state(), rev.key_id);
      return out({ ok: true, key_id: rev.key_id, revoked_on: rev.revoked_on, ...(notes.length ? { warnings: notes } : {}) }, () => [say`Revoked key ${rev.key_id}.`, ...notes.map((n) => say`  warning: ${n}`)], flags);
    }
    case "registry": {
      if (pos[1] === "build") {
        const outDir = resolve(need("out"));
        const r = buildRegistry(state(), outDir, { url: str(flags, "url") });
        out({ ok: !r.skipped.length, out: outDir, ...r }, () => say`Built the registry in ${outDir}: ${r.agents} certificates, ${r.files.length} files${joined(r.warnings.map((w) => say`\n  warning: ${w}`), "")}${joined(r.skipped.map((s) => say`\n  LEFT OUT: ${s.serial}: ${s.why}`), "")}${r.skipped.length ? say`\n  Everything else is written, with the revocation list. Repair these certificates in the issuer state, or issue them again.` : ""}`, flags);
        if (r.skipped.length) process.exitCode = 1;
        return;
      }
      if (pos[1] === "verify") {
        const src = pos[2] ?? fail("BAD_ARGS", "missing <dir|url>", flags);
        if ("head-file" in flags && !str(flags, "head-file")) fail("BAD_ARGS", "--head-file needs a value", flags); // as in refresh-status
        const headFile = str(flags, "head-file");
        if (headFile !== undefined && isUrl(src)) fail("BAD_ARGS", "--head-file goes with a registry folder that you publish, not with a URL", flags);
        const roots = trustRoots();
        const r = await verifyRegistry(isUrl(src) ? src : resolve(src), { roots: roots.roots, rootsSource: roots.source, leftOut: str(flags, "left-out")?.split(","), futureLines: str(flags, "future-lines")?.split(",").map(Number), headFile });
        if (r.ok && headFile !== undefined && r.log_head) keepHead(headFile, r.log_head);
        out(r, () => [r.ok ? say`✓ registry ok: ${r.agents.length} certificates` : say`✗ ${r.problems.length} problems`, ...r.problems.map((p) => say`  ${p}`), ...r.agents.map((a) => say`  ${a.serial} ${a.status}`), ...r.warnings.map((w) => say`  warning: ${w}`)], flags);
        process.exitCode = r.ok ? 0 : 1;
        return;
      }
      return fail("BAD_ARGS", "issuer registry build|verify", flags);
    }
    default:
      fail("BAD_ARGS", "issuer commands: keygen, delegate, issue, revoke, revoke-key, registry build, registry verify. Run stet help.", flags);
  }
}

/** The mandate file for stet issuer issue|renew (since 0.24). issueCert says that it is required. */
function issueMandate(flags: Flags): Buffer | undefined {
  const f = str(flags, "mandate");
  if (f !== undefined && !existsSync(f)) fail("NOT_FOUND", `no such file: ${f}`, flags);
  if (f === undefined && flags["mandate-not-checked"] === true) warn(say`stet: warning: --mandate-not-checked: nobody read the mandate of this request. It may be an expired Stet mandate, or one for another agent, that the operator filed under another format`);
  return f === undefined ? undefined : readFileSync(f);
}

/** The level of a certificate in the issuer state (for renew without --level). */
function oldLevel(state: string, serial: string): string | undefined {
  const f = join(state, "certs", `${serial}.json`);
  return existsSync(f) ? (JSON.parse(readFileSync(f, "utf8")) as AgentCert).level : undefined;
}

/**
 * Statements and testers' keys for stet issuer issue|renew. Statements come from --evidence <dir>. Keys come from
 * the testers' domains; --evidence-keys files only at verified, or at audited with --trust-local-keys (logged in
 * <state>/evidence-keys-overrides.log), because the operator could have supplied such a file (review F-5).
 */
async function issueEvidence(req: AgentRequest, flags: Flags, level: string | undefined, state: string) {
  if (!req?.evidence?.length) return undefined;
  const E = await import("./evidence");
  const dir = str(flags, "evidence") ?? fail("BAD_ARGS", "the request lists evidence: pass --evidence <dir> with the statement files", flags);
  const files = list(flags, "evidence-keys");
  const trust = flags["trust-local-keys"] === true;
  if (level === "audited" && files?.length && !trust) fail("BAD_ARGS", "at audited the testers' keys are fetched from their domains: --evidence-keys needs --trust-local-keys (only for files you got from the tester yourself, never from the operator)", flags);
  const r = await E.resolveEvidence(req.evidence, req.operator.domain, { dir: resolve(dir!), keysFiles: files, offline: true });
  if (flags.offline !== true) {
    const need = req.evidence.filter((e) => {
      const d = E.issuerDomain(e.issuer);
      return !!d && !E.operatorControlled(d, req.operator.domain) && !r.keys.has(d) && r.statements.has(e.sha256);
    });
    const more = await E.resolveEvidence(need, req.operator.domain, { dir: resolve(dir!), offline: false });
    for (const [d, k] of more.keys) {
      r.keys.set(d, k);
      r.keysSource.set(d, "online");
    }
  }
  if (trust && files?.length) {
    const line = { ts: new Date().toISOString(), agent: req.agent.id, level, files: files.map((f) => ({ file: f, sha256: sha(readFileSync(f)) })) };
    appendFileSync(join(state, "evidence-keys-overrides.log"), JSON.stringify(line) + "\n");
    warn(say`stet: warning: --trust-local-keys: tester keys taken from local files, logged in ${join(state, "evidence-keys-overrides.log")}`);
  }
  return { statements: [...r.statements.values()], keys: r.keys, keysSource: r.keysSource, trustLocalKeys: trust };
}

// Evidence from testers (EVIDENCE.md).
async function evidenceCommand(root: string, pos: string[], flags: Flags) {
  const E = await import("./evidence");
  for (const k of ["agent", "build", "prompts", "manifest", "build-file", "kind", "by", "key", "expires", "summary", "report-uri", "out", "domain", "not-after", "evidence-keys", "cert"]) {
    if (flags[k] === true) fail("BAD_ARGS", `--${k} needs a value`, flags);
  }
  const readStatement = (f: string | undefined) => {
    if (!f) fail("BAD_ARGS", "missing <statement.json>", flags);
    if (!existsSync(f!)) fail("NOT_FOUND", `no such file: ${f}`, flags);
    try {
      return parseSigned(readFileSync(resolve(f!), "utf8"));
    } catch {
      return fail("BAD_ARGS", `${f} is not JSON, or has a key twice`, flags);
    }
  };
  // Keys of the statement's issuer: from --evidence-keys, else https://<domain>/.well-known/stet-evidence-keys.json.
  const keysFor = async (stmt: unknown, operatorDomain: string) => {
    const s = stmt as { issuer?: unknown };
    const entry = { kind: "other" as const, issuer: String(s?.issuer ?? ""), sha256: E.statementSha(stmt), expires: "2000-01-01" };
    const r = await E.resolveEvidence(E.issuerDomain(entry.issuer) ? [entry] : [], operatorDomain, { keysFiles: list(flags, "evidence-keys"), offline: flags.offline === true });
    const d = E.issuerDomain(entry.issuer) ?? "";
    return { keys: r.keys.get(d), keysError: r.keysErrors.get(d), keysInvalid: r.keysInvalid.get(d) };
  };
  const show = (c: { status: string; problems: string[]; self_issued: boolean }, s: unknown) => {
    const x = s as { kind?: string; issuer?: string; subject?: { agent?: string; build_sha256?: string }; expires?: string; summary?: { tests: number; pass: number; fail: number } };
    return joined([say`${c.status === "pass" ? say`✓` : c.status === "unchecked" ? say`?` : say`✗`} ${c.status}: ${x.kind} by ${x.issuer}${c.self_issued ? " (self-issued by the operator, does not count for audited)" : ""}`, say`  about ${x.subject?.agent} build ${String(x.subject?.build_sha256).slice(0, 12)}… · expires ${x.expires}${x.summary ? ` · ${x.summary.pass}/${x.summary.tests} pass, ${x.summary.fail} fail` : ""}`, ...c.problems.map((p) => say`  ${p}`)], "\n");
  };
  switch (pos[0]) {
    case "keygen": {
      const dir = resolve(str(flags, "out") ?? fail("BAD_ARGS", "--out <dir> is required (keep the private key out of any fact folder)", flags));
      const domain = str(flags, "domain") ?? fail("BAD_ARGS", "--domain <your domain> is required: the keys file is served there", flags);
      const notAfter = str(flags, "not-after") ?? addDays(today(), 365);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const priv = join(dir, "evidence.private.pem");
      const pub = join(dir, "evidence.pub.pem");
      if (existsSync(priv) || existsSync(pub)) fail("BAD_ARGS", `${priv} or ${pub} exists: not overwriting a key`, flags);
      const keysFile = join(dir, "stet-evidence-keys.json");
      const k = generateEd25519();
      const doc = E.addKey(existsSync(keysFile) ? (JSON.parse(readFileSync(keysFile, "utf8")) as import("./evidence").EvidenceKeys) : undefined, domain!, k.publicPem, notAfter);
      writeFileSync(priv, k.privatePem, { mode: 0o600 });
      writeFileSync(pub, k.publicPem);
      writeFileSync(keysFile, JSON.stringify(doc, null, 2) + "\n");
      return out({ ok: true, private: priv, public: pub, keys_file: keysFile, key_sha256: keyFingerprint(k.publicPem), serve_at: E.keysUrl(domain!) }, () => say`Wrote ${priv} (mode 600, move it into your password manager), ${pub} and ${keysFile}\n  key sha256 ${keyFingerprint(k.publicPem)}\n  Serve ${keysFile} at ${E.keysUrl(domain!)}`, flags);
    }
    case "sign": {
      personOnly("stet evidence sign", flags, "");
      const report = pos[1] ?? fail("BAD_ARGS", "missing <report>: the file the statement is about (its sha256 is signed)", flags);
      if (!existsSync(report!)) fail("NOT_FOUND", `no such file: ${report}`, flags);
      const need = (k: string) => str(flags, k) ?? fail("BAD_ARGS", `--${k} is required`, flags);
      const summaryFile = str(flags, "summary");
      const summary = summaryFile ? JSON.parse(readFileSync(resolve(summaryFile), "utf8")) : undefined;
      // The build: --build-file <build.json> (from the operator), or --build <material> --prompts <prompts> [--manifest <sha256>].
      const bf = str(flags, "build-file");
      const m = bf ? (JSON.parse(readFileSync(resolve(bf), "utf8")) as BuildManifest) : undefined;
      if (m && manifestProblems(m).length) fail("BAD_ARGS", `${bf}: ${manifestProblems(m).join("; ")}`, flags);
      const build = m ? { build: m.material_sha256, prompts: m.prompts_sha256, manifest: flags["bind-code"] === true ? m.sha256 : undefined } : { build: need("build"), prompts: need("prompts"), manifest: str(flags, "manifest") };
      const st = E.signStatement(loadPrivateKey(need("key")), { agent: need("agent"), ...build, kind: need("kind"), by: need("by"), reportBytes: readFileSync(resolve(report!)), reportUri: str(flags, "report-uri"), expires: str(flags, "expires"), summary });
      const h = E.statementSha(st);
      const file = resolve(str(flags, "out") ?? `stet-evidence-${h.slice(0, 16)}.json`);
      writeFileSync(file, JSON.stringify(st, null, 2) + "\n");
      return out({ ok: true, file, sha256: h, expires: st.expires, warnings: summary ? [] : ["no --summary: tests, pass and fail are 0"] }, () => say`Wrote ${file} (${st.kind} by ${st.issuer} about ${st.subject.agent}, expires ${st.expires})\n  sha256 ${h}${summary ? "" : say`\n  warning: no --summary: tests, pass and fail are 0`}\n  Send it to the operator: ${paste(`stet evidence add ${shellWord(basename(file), "file")}`)}`, flags);
    }
    case "verify": {
      const stmt = readStatement(pos[1]);
      const certFile = str(flags, "cert");
      let cert: AgentCert | undefined;
      let checked: { checked: boolean; level: string | undefined; reasons: string[]; warnings?: string[] } | undefined;
      if (certFile) {
        const doc = readStatement(certFile);
        const own = allowSelfDeclared(flags);
        // Since 0.24: the agent, the build and the operator come from this file, so it must verify itself.
        try {
          cert = (await import("./disclose")).unwrapCertificate(doc) as AgentCert;
          const r = (await verifyDocument(doc, { registry: str(flags, "registry"), offline: flags.offline === true, issuerFile: str(flags, "issuer"), revokedFile: str(flags, "revoked"), logFile: str(flags, "log"), evidenceKeysFiles: list(flags, "evidence-keys") })).results[0]!;
          // Not in the issuer's log: it did not issue it. After a stolen key nobody knows who asked for it, or signed.
          const stolen = r.details.some((d) => d.startsWith("revoked: ") && ![...KEY_STILL_GOOD].some((k) => d.includes(k)));
          const unproven = stolen || r.reasons.some((x) => ["bad_format", "bad_signature", "untrusted_issuer", "not_in_log"].includes(x)) || (r.level === "self_declared" && !own);
          const open = r.warnings.filter((w) => /^(revocation|log) not checked/.test(w));
          checked = { checked: !unproven, level: r.level, reasons: r.reasons, ...(open.length && r.level !== "self_declared" ? { warnings: open } : {}) };
        } catch (e) {
          checked = { checked: false, level: "unknown", reasons: [`bad_format: ${(e as Error).message}`] };
        }
      }
      const s = stmt as { subject?: { agent?: string; build_sha256?: string } };
      const agentId = cert?.agent?.id ?? String(s?.subject?.agent ?? "");
      const operatorDomain = cert?.operator?.domain ?? "";
      const k = await keysFor(stmt, operatorDomain);
      const c0 = E.checkStatement(stmt, { agent: agentId, operatorDomain, receiptKey: cert?.agent?.receipt_key ?? "", build: cert?.agent.build, on: today(), ...k });
      // Without --cert there is nothing to compare the build or the operator with: only the signature was checked (review F-8).
      const c = !cert && c0.status === "pass" ? { ...c0, status: "signature_only" as const, problems: ["signature and key only: pass --cert <certificate.json> to compare the agent, the build and the operator"] }
        : checked && !checked.checked && c0.status === "pass" ? { ...c0, status: "not_checked" as const, problems: [`the certificate in --cert is not verified itself (${checked.reasons.join(", ")}), and the agent, the build and the operator come from it. ${checked.level === "self_declared" ? "It is self-declared: --allow-self-declared accepts that" : checked.reasons.includes("untrusted_issuer") ? "Give the issuer document with --issuer <issuer.json>, or a registry with --registry" : "Ask the operator for the certificate that is valid now"}`] }
        : c0;
      const listed = cert ? (cert.evidence ?? []).some((e) => e.sha256 === E.statementSha(stmt)) : undefined;
      out({ ...c, sha256: E.statementSha(stmt), ...(cert ? { listed_in_certificate: listed } : {}), ...(checked ? { certificate: checked } : {}) }, () => [show(c, stmt), checked?.checked && checked.reasons.length ? say`  note: the certificate itself is not valid now: ${joined(checked.reasons)}` : undefined, checked?.checked && checked.warnings ? say`  note: about the certificate: ${joined(checked.warnings)}` : undefined, cert && !listed ? say`  note: the certificate does not list this statement` : undefined], flags);
      process.exitCode = c.status === "pass" ? 0 : 1;
      return;
    }
    case "add": {
      const stmt = readStatement(pos[1]);
      const shape = E.statementShapeProblems(stmt);
      if (shape.length) fail("BAD_ARGS", `not a valid statement: ${shape.join("; ")}`, flags);
      const req = existsSync(requestPath(root)) ? (JSON.parse(readFileSync(requestPath(root), "utf8")) as AgentRequest) : undefined;
      const agentId = req?.agent.id ?? (str(flags, "agent") !== "unknown" ? str(flags, "agent") : undefined) ?? fail("NOT_FOUND", "no .stet/agent/request.json: run stet agent init first (or pass --agent agent:<id>)", flags);
      const domain = /^agent:([^/]+)\//.exec(agentId!)?.[1] ?? "";
      let build = req?.agent.build;
      const bp = join(stetDir(root), "agent", "build.json");
      if (existsSync(bp)) build = JSON.parse(readFileSync(bp, "utf8")) as BuildManifest as unknown as AgentCert["agent"]["build"];
      ensureKeys(root);
      const { publicKeyPem } = await import("./receipts");
      const c = E.checkStatement(stmt, { agent: agentId!, operatorDomain: domain, receiptKey: publicKeyPem(root), build, on: today(), ...(await keysFor(stmt, domain)) });
      // A prompts or code change since the test is allowed here (a warning at verified); another material build is not.
      if (c.status !== "pass" && c.status !== "unchecked" && !(c.status === "build_mismatch" && c.build_diff !== "material")) fail("BAD_ARGS", `not added: ${c.status}: ${c.problems.join("; ")}`, flags);
      const file = E.storeStatement(E.evidenceDir(stetDir(root)), stmt as import("./evidence").EvidenceStatement);
      const warnings = [...(c.status === "build_mismatch" ? [`${c.problems.join("; ")}: it does not count for audited until the tester signs the current build`] : []), ...(c.status === "unchecked" ? [`signature not checked: ${c.problems.join("; ")}. The issuer checks it before issuing.`] : []), ...(!build ? ["no build fingerprint here: the build in the statement was not compared"] : []), ...(c.self_issued ? ["self-issued: it is shown in the certificate but does not count for audited"] : [])];
      return out({ ok: true, file, sha256: E.statementSha(stmt), status: c.status, self_issued: c.self_issued, warnings }, () => say`Stored ${file}\n  Next: stet agent init … again, so the request lists it. Publish the file at ${E.statementUrl(domain, E.statementSha(stmt))} so others can check it${joined(warnings.map((w) => say`\n  warning: ${w}`), "")}`, flags);
    }
    default:
      return fail("BAD_ARGS", "evidence commands: keygen, sign, verify, add. Run stet help.", flags);
  }
}

main();

/**
 * --attest-policy and --trust-extra-root for stet issuer issue|renew. The extra root (a PEM certificate or public key)
 * adds one vendor root beyond the pinned AMD roots: it prints a warning, and the log line of a certificate whose chain
 * ends in it records extra_root_sha256 (AGENT-CERT.md, Pinned roots).
 */
function attestTrust(flags: Flags): { attestPolicy?: import("./tee").AttestPolicy; extraRoot?: string; inferencePolicy?: import("./inference").InferencePolicy } {
  const extraRoot = trustExtraRoot(flags);
  const policy = attestPolicy(flags, extraRoot);
  const inference = inferencePolicyFlag(flags, extraRoot);
  if (extraRoot && !policy && !inference) fail("BAD_ARGS", "--trust-extra-root needs --attest-policy or --inference-policy", flags);
  return { ...(policy ? { attestPolicy: policy } : {}), ...(extraRoot ? { extraRoot } : {}), ...(inference ? { inferencePolicy: inference } : {}) };
}

/** --inference-policy <file> (since 0.15): the issuer's stet-inference-policy (INFERENCE.md). */
function inferencePolicyFlag(flags: Flags, extraRoot?: string): import("./inference").InferencePolicy | undefined {
  if (flags["inference-policy"] === undefined) return undefined;
  const f = str(flags, "inference-policy") ?? fail("BAD_ARGS", "--inference-policy needs a file", flags);
  if (!existsSync(f!)) fail("NOT_FOUND", `no such file: ${f}`, flags);
  let p: unknown;
  try {
    p = parseStrictJson(readFileSync(f!, "utf8")); // a key twice is refused, never "last one wins"
  } catch (e) {
    return fail("BAD_ARGS", `${f}: ${(e as Error).message}`, flags);
  }
  const problems = inferencePolicyProblems(p, extraRoot ? [extraRoot] : []);
  if (problems.length) fail("BAD_ARGS", `${f} is not a valid stet-inference-policy: ${problems.join("; ")}`, flags);
  const policy = p as import("./inference").InferencePolicy;
  for (const w of [...inferenceMinTcbWarnings(policy, f!), ...inferenceHostDataWarnings(policy, f!)]) warn(say`${w}`);
  return policy;
}

function trustExtraRoot(flags: Flags): string | undefined {
  if (flags["trust-extra-root"] === undefined) return undefined;
  const f = str(flags, "trust-extra-root") ?? fail("BAD_ARGS", "--trust-extra-root needs a PEM file (certificate or public key)", flags);
  if (!existsSync(f!)) fail("NOT_FOUND", `no such file: ${f}`, flags);
  const text = readFileSync(f!, "utf8");
  let sha256: string;
  try {
    const cert = splitPem(text);
    if (cert.length > 1) throw new Error("one root per --trust-extra-root");
    sha256 = keyFingerprint(cert.length ? new X509Certificate(cert[0]!).publicKey.export({ type: "spki", format: "pem" }).toString() : text);
  } catch (e) {
    return fail("BAD_ARGS", `${f} is not a PEM certificate or public key: ${(e as Error).message}`, flags);
  }
  if (isPinnedArk(sha256)) fail("BAD_ARGS", `${f} is a pinned AMD root already (${sha256}): leave out --trust-extra-root`, flags);
  warn(say`stet: warning: --trust-extra-root: trusting vendor root ${sha256} from ${f} besides the pinned AMD roots. A certificate whose chain ends in it records extra_root_sha256 in the log, and verifiers do not show it as attested.`);
  return sha256;
}

/** --attest-policy <file>: the issuer's attestation policy (stet-attest-policy, AGENT-CERT.md). */
function attestPolicy(flags: Flags, extraRoot?: string): import("./tee").AttestPolicy | undefined {
  const f = str(flags, "attest-policy");
  if (!f) return undefined;
  if (!existsSync(f)) fail("NOT_FOUND", `no such file: ${f}`, flags);
  let p: unknown;
  try {
    p = JSON.parse(readFileSync(f, "utf8"));
  } catch (e) {
    return fail("BAD_ARGS", `${f}: ${(e as Error).message}`, flags);
  }
  const problems = attestPolicyProblems(p, extraRoot ? [extraRoot] : []);
  if (problems.length) fail("BAD_ARGS", `${f} is not a valid stet-attest-policy: ${problems.join("; ")}`, flags);
  const policy = p as import("./tee").AttestPolicy;
  // min_tcb stays optional, but an issuer must see that it accepts any firmware (review of PR #36).
  const warning = minTcbWarning(policy, f);
  if (warning) warn(say`${warning}`);
  return policy;
}

/** stet keys show | new --alg ed25519|p256 | hardware --kind secure-enclave|tpm|pkcs11 (since 0.13). */
async function keysCommand(root: string, pos: string[], flags: Flags) {
  const H = await import("./hwkeys");
  const { folderPrivateKey } = await import("./receipts");
  const K = await import("./keys");
  const dir = join(stetDir(root), "keys");
  const hasReceipts = readReceipts(root).length > 0;
  const show = () => {
    if (!existsSync(join(dir, "public.pem")) && !existsSync(H.hardwarePath(dir))) return fail("NOT_FOUND", "this folder has no key yet: run stet init", flags);
    try {
      folderPrivateKey(root); // the same checks as signing: hardware.json and private.pem never together
    } catch (e) {
      return fail("BAD_KEYS", e as Error, flags);
    }
    const pub = join(dir, "public.pem");
    if (!existsSync(pub)) return fail("NOT_FOUND", "this folder has no key yet: run stet init", flags);
    const pem = readKey(pub);
    const hw = existsSync(H.hardwarePath(dir)) ? H.readHardwareKeyFile(dir) : undefined;
    const info = { alg: K.publicKeyAlg(pem), storage: hw ? hw.kind : "file", key_sha256: K.keyFingerprint(pem), public_key: pub };
    return out(info, () => say`${ours(info.alg ?? "")} ${info.storage} key ${info.key_sha256}\n  ${pub}`, flags);
  };
  /** The pin moves to the new key, so it must be good now. A key that signed receipts stays, also when the log is gone. */
  const refuseNewKey = (has: boolean) => {
    const changed = policyProblem(root);
    if (changed) fail("POLICY_CHANGED", changed, flags);
    const head = has && !hasReceipts ? readHead(root) : undefined;
    if (head && (head.key_sha256 === undefined || head.key_sha256 === folderKeySha(root))) fail("BAD_ARGS", `the key of this folder signed ${head.count} receipts, and the receipt log is gone. Put .stet/receipts back, or use a new folder for the new key: stet init --root <new folder>`, flags);
  };
  switch (pos[0] ?? "show") {
    case "show":
      return show();
    case "new": {
      const alg = str(flags, "alg") ?? "ed25519";
      if (alg !== "ed25519" && alg !== "p256") fail("BAD_ARGS", "--alg must be ed25519 or p256", flags);
      const has = existsSync(join(dir, "private.pem")) || existsSync(H.hardwarePath(dir));
      if (has && hasReceipts) fail("BAD_ARGS", "this folder has a key and receipts: a new key would not match the old receipts", flags);
      if (has && flags.replace !== true) fail("BAD_ARGS", "this folder has a key already: pass --replace to move it aside (no receipts were signed with it)", flags);
      refuseNewKey(has);
      const k = alg === "p256" ? K.generateP256() : K.generateEd25519();
      const files = ["private.pem", "public.pem", "hardware.json"].map((f) => join(dir, f));
      for (const f of files) refuseLinks(root, f); // all, before the old keys are moved
      ignoreKeys(root);
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      keepPin(root, () => {
        for (const f of files) if (existsSync(f)) renameSync(f, `${f}.replaced-${stamp}`);
        writeInside(root, join(dir, "private.pem"), k.privatePem, { mode: 0o600 });
        writeInside(root, join(dir, "public.pem"), k.publicPem);
      });
      return show();
    }
    case "hardware": {
      const kind = str(flags, "kind") ?? fail("BAD_ARGS", `--kind ${H.HARDWARE_KINDS.join("|")} is required`, flags);
      ignoreKeys(root);
      refuseNewKey(existsSync(join(dir, "private.pem")) || existsSync(H.hardwarePath(dir)));
      try {
        keepPin(root, () => void H.createHardwareKey(dir, kind!, { hasReceipts, replace: flags.replace === true, requirePresence: flags["require-presence"] === true }));
      } catch (e) {
        return fail(e instanceof H.HardwareUnavailable ? "UNSUPPORTED" : "BAD_ARGS", (e as Error).message, flags);
      }
      return show();
    }
    default:
      return fail("BAD_ARGS", "keys commands: show, new --alg ed25519|p256, hardware --kind secure-enclave|tpm|pkcs11", flags);
  }
}
