#!/usr/bin/env bun
import { appendFileSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, realpathSync, renameSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { attest, sign, StetError, type AttestResult } from "./attest";
import { check, stats, type Finding } from "./check";
import { loadConfig, stetDir, writeDefaultConfig } from "./config";
import { ensureKeys, readReceiptLines, readReceipts, verifyLines, verifyReceipts, writeReceipt, factRef } from "./receipts";
import { buildFactsDoc, fetchVerified, LLMS_LINE, writeDiscovery, writeFactsDoc } from "./publish";
import { conflictedPaths } from "./check";
import { factValidity } from "./validity";
import { renewQueue, sourceTask } from "./renew";
import { buildReport, renderHtml, renderMarkdown, renderText } from "./report";
import { brief } from "./brief";
import { checkSources, drifted, sourceFingerprint } from "./sources";
import { AGENT_RULES, withRules } from "./rules";
import { factPath, readFact, scan } from "./scan";
import { readHead, writePin } from "./anchor";
import { WBA_DIRECTORY_PATH, wbaDirectory, wbaDirectoryUrl } from "./wba";
import { getFact, searchFacts, type Mode } from "./serve";
import { addDays, today } from "./spec";
import { buildRequest, issueIntoState, renewIntoState, type RenewReason, LEVEL_LABEL, parseChecks, requestPath, selfDeclare, verifyRequest, writeRequest, type AgentCert, type AgentRequest, type Autonomy, type CertCheck, type MandatePart } from "./agentcert";
import { verifyTarget, applyStrict } from "./agentverify";
import { BuildError, archivePath, buildManifest, buildPath, changeVerdict, diffManifests, loadBuildInput, mandateHash, manifestProblems, writeManifest, type BuildChange, type BuildManifest } from "./build";
import { delegate, keygen, parseNextUpdate, refreshRevocations, revokeCert, revokeKey, type CertRevokeReason, type KeyRevocation, type KeyRole } from "./issuer";
import { randomBytes, X509Certificate } from "node:crypto";
import { attestPolicyProblems, minTcbWarning, splitPem } from "./tee";
import { inferenceHostDataWarnings, inferenceIssueText, inferenceMinTcbWarnings, inferencePolicyProblems, MAX_REQUEST_BYTES, parseStrictJson } from "./inference";
import { isPinnedArk } from "./tee-roots";
import { generateEd25519, generateP256, keyFingerprint, loadPrivateKey, publicKeyAlg, sha, type SigningKey } from "./keys";
import { addPerson, loadPeople, peoplePath } from "./people";
import { KNOWN_FLAGS, suggestFlag } from "./flags";
import { mandateFileProblem, mandateSigStatus, signMandate } from "./mandatesig";
import { hasFolderKey, pseudonym, queryHmac } from "./privacy";
import { hardwarePath } from "./hwkeys";
import { buildRegistry, verifyRegistry } from "./registry";
import { trustRoots } from "./trust";
import { processReporter, type TermStateReporter } from "./termstate";
import { checkState, renewState, watchUntilValid } from "./watch";
import { buildCases, buildReport as buildBehaviorReport, sourceCard, withRepeats, withVariants, describeTarget, importExternal, loadLimits, parseImports, parseTarget, reportSha, runCases, suggestedCheck, verifyReport, type BehaviorReport } from "./behave";

const VERSION = "0.23.0";

const HELP = `stet ${VERSION} — certificates for the facts your AI agents use

Usage: stet <command> [options]   (JSON output when piped or with --json)

  init [--agents-file <AGENTS.md|CLAUDE.md>]   Create .stet/ (config, signing key, agent rules); optionally add the rules to your agent file
  brief                        Two lines for the start of an agent session (hook-friendly, always exit 0)
  check [--stats] [--strict] [--format github]   List expired, unsourced, unsigned and conflicting facts. Exit 1 on errors.
  check --watch [--interval <s>]   Re-run the check (default every 2 s, terminal only), print changes, exit 0 once all facts are valid
  report [--html <file>] [--format markdown]   Folder health for people: what to sign, conflicts, expired, receipts (terminal, HTML or JSON)
  report --audit --from YYYY-MM-DD --to YYYY-MM-DD [--cert <file|serial|agent-id>] [--receipts f.jsonl --key public.pem [--gateway-key pem]]
         [--head <count>:<sha256>[:<day>]] [--sample N --seed random|<hex>] [--csv <file>] [--format markdown]
         [--registry r] [--offline] [--issuer f --revoked f --log f] [--for-cert f,...]
                               Evidence for auditors for one period: log integrity, actions, approvals by person, denied and blocked calls, builds (AUDITORS.md)
  renew [--max N] [--sources]  Work queue for an agent (--sources: also re-read sources and put changed ones first): which facts to re-check and the exact next command
  attest <file> --by agent:<id> --result confirmed|changed|refuted --evidence "..." [--source s] [--quote "text in the source"] [--risk low|high] [--owner o] [--subject s --value v]
  sources                      Re-read every source (URL or file) and list facts whose source changed. Exit 1 on changes.
  sign <file> --by person:<email> --key <private.pem>|- [--note "..."] [--unkeyed]   A person confirms a high-risk fact
                               (needs .stet/people.yml with the person's key; --unkeyed signs a typed name only, check warns UNKEYED_SIGN)
  person keygen --out <dir>    A personal signing key, outside the fact folder
  mandate sign <mandate.json> --by person:<email> --key <private.pem>|-   The responsible person signs the mandate (writes <mandate>.sig.json)
  mandate verify <mandate.json> [--pub f]   signed / not signed / bad (exit 0 only for signed). act check and gateway deny a bad
                               signature, and an unsigned mandate when .stet/config.yml has mandate.require_signature: true
  pin                          After a person reviewed .stet/people.yml and risk.high_paths: pin that policy outside the folder
  person add person:<email> --pub <public.pem>   List a person who may sign (review this file like code)
  person list                  Who may sign, with key fingerprints
  get <file> [--mode verified|annotate]            Read one fact through the certificate gate (writes a receipt)
  search <query> [--mode ..] [--limit N]           Search facts; verified mode serves only valid facts
  receipts [verify] [--limit N]                    Show or verify the signed receipt chain
  receipts query <search text>                     Find receipts for a search (search text is stored as a keyed hash)
  receipts verify --file <x.jsonl> --key <public.pem>   Verify someone else's receipts (auditors)
                               [--strict]: warnings (receipts_failed, receipt_lock_held, witness) exit 1 too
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
                       https only. Without --key, the first key seen per domain is kept; a new key needs --accept-new-key
  mcp                          Start the MCP server (stdio)

Behaviour check (see AGENT-CERT.md#behaviour-report):
  behave cases [--mandate-file f] [--max N] [--variants 1-5] [--repeat 1-20]   The test cases built from your checked facts and mandate limits
  behave run --target <http(s)://…|openai:<base url>#<model>|cmd:<command>> [--system <file>] [--import garak:f,inspect:f,promptfoo:f,tau2:f]
             [--mandate-file f] [--max N] [--timeout <ms>] [--out <file>] [--by auditor:<id>]
                               Ask the agent, score each reply, write a signed behaviour report. Exit 1 on a failed case.
                               STET_AGENT_KEY is sent as a Bearer token. Replies are stored in the report, the key is not.
  behave import --import garak:f[,inspect:f,…] [--out <file>]   A signed report from open-source test tools only
  behave verify <report.json> [--key <public.pem>]   Check a report's signature and hashes; prints its evidence_sha256
  behave map                   Which MITRE ATLAS and AIUC-1 ids each case kind is evidence for
  behave card <report.json>    A dated source card for the AIUC catastrophe model (draft for review)
  behave evidence <report.json> [--kind redteam] [--expires YYYY-MM-DD] [--out f]
                               Sign the report as evidence by the operator (self-issued: shown, never counts for audited)
  act check --action <name> [--amount 480.00 --currency USD] [--mandate f] [--observe] [--args-file f|-]
             [--cert <file|serial|agent-id>] [--registry r] [--offline] [--status-max-age 300] [--receipts f.jsonl]
             [--approval <approval.json> --agent agent:<id> [--args-file f|--args-sha256 h]]
             [--for agent:<id> --agent agent:<id> [--for-cert <file|serial|agent id>] [--for-request <request.json>] [--nonce-dir d]]
                               (0.15) the call is made for another agent: the mandate's on_behalf decides (deny,
                               own_mandate, both). Without a signed --for-request, the requester is only a claim.
                               Mandate check before a tool call: exit 0 allow, 4 ask (a person approves), 3 deny.
                               --args-file: the call's arguments (JSON object), checked against the mandate's
                               arg_rules (recipient domains, URL hosts, allowed values). Rules but no arguments: deny.
                               An ask with a valid signed approval (--approval) exits 0 and reserves the approval for
                               this call; the decision stays ask.
                               Denies first when the agent is stopped, or with --cert (or STET_CERT) when the certificate
                               is revoked, expired, not trusted or its status is unknown. These denies also apply with --observe.
  act record --action <name> --agent agent:<id> --decision allow|ask|deny [--outcome ok|error|blocked|unknown]
             [--amount .. --currency ..] [--args-file f|- | --args-sha256 h] [--result-file f | --result-sha256 h] [--tool ..]
             [--approved-by person:<email> | --approval <approval.json>] [--started-at <ISO time of the check>]
             [--for agent:<id> [--for-request <request.json>]]   (0.15) the call was made for another agent
                               Signed receipt for one tool call (hashes of arguments and result only).
                               --approval: a signed approval; it must match the call (at --started-at) and a key in the
                               mandate's approvers (no mandate: .stet/people.yml). If not, the receipt is still written
                               without the approval counting, and the exit code is 1
  act approve --agent agent:<id> --action <name> [--amount .. --currency ..] [--args-file f|- | --args-sha256 h]
             --by person:<email> --key <person.pem>|- [--ttl 15m] [--mandate f] [--out f] [--for agent:<id>]
                               A person signs one call with their own key (stet person keygen). Valid up to --ttl (max 24h), use once
  act request --requester agent:<id> --agent agent:<id> --action <name> (--args-file f|- [--canonical] | --args-sha256 h)
             --executor-key <public.pem|certificate.json> [--amount .. --currency ..] [--out f]
                               (0.15) The requester signs one call that another agent makes for it, with this folder's
                               receipt key. Valid 5 minutes, for one call
  act stop [--reason ".."]     Kill switch: every stet act check denies until stet act resume. STET_STOP=1 does the same
  act resume                   Remove the stop

Gateway (see GATEWAY.md): the mandate check outside the agent, as an MCP proxy in front of the real server
  gateway (--upstream-cmd "<cmd args>" | --upstream-url <http(s) MCP endpoint>) --mandate <file> --cert <file|serial|agent id>
          [--approvals-dir d] [--key gateway.pem] [--listen stdio|http://127.0.0.1:PORT] [--observe] [--hide-unmapped]
          [--agent agent:<id>] [--registry r] [--offline] [--status-max-age s] [--cancel-grace 30]
          [--max-sessions 8] [--session-idle 1800]   (http: sessions at most, seconds without messages before one ends)
          [--peer-certs a.json,b.json]   (0.15) requesters' certificates for calls made on behalf of another agent
          [--nonce-dir d]                (0.15) a nonce store for signed requests shared by gateways and replicas (or STET_NONCE_DIR)
                                         (params._meta "stet/on_behalf_of"); others are looked up in the registry
                               Forwards every message; each tools/call is checked (kill switch, mandate, signed approval)
                               and gets an act receipt signed with the gateway key (checked_by: gateway)
  gateway keygen --out <dir> [--alg ed25519|p256]   The gateway key (gateway.pem, gateway.pub.pem); name it with stet agent init --gateway-key
  deal offer --terms <terms.json> [--role buyer] [--cert <cert.json>] [--out f]   Sign deal terms as this agent (DEALS.md)
  deal accept <offer.json> [--role seller] [--cert f] [--out f]   Add this agent's signature to another agent's offer
  deal cancel <deal.json> --reason "…" [--cert f] [--out f]       Ask to cancel. The deal stays; the record says who and why
  deal accept-cancel <deal.json> <cancel.json> [--cert f] [--out f]   Agree to the other party's cancel
  deal verify <deal.json|bundle.json> [records…] [--certs a.json,b.json] [--online] [--registry r]
                               valid, cancelled, disputed or invalid, with reasons. Exit 1 unless valid or cancelled
  deal bundle <deal.json> [records…] --certs a.json,b.json [--out f]   One file for an insurer or a payment provider

Certified agents (see AGENT-CERT.md):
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
                               Check a certificate. Exit 0 only for a valid Stet Certified agent.
                               wba:<keyid> (0.22): the Web Bot Auth keyid of a signed request; the certificate must name that key
  agent show <target>          Same check, longer human summary

Evidence from testers (see EVIDENCE.md):
  evidence keygen --out <dir> --domain <your domain> [--not-after YYYY-MM-DD]   A tester's signing key and the
                               stet-evidence-keys.json to serve at https://<domain>/.well-known/stet-evidence-keys.json
  evidence sign <report> --agent agent:<id> (--build-file <build.json> [--bind-code] | --build <material sha256> --prompts <sha256> [--manifest <sha256>])
             --kind redteam|guardrail|sandbox|monitoring|other
             --by org:<domain> --key <private.pem>|- [--expires YYYY-MM-DD] [--summary summary.json] [--report-uri https://…] [--out f]
                               A tester signs a statement about one agent build (default 90 days, at most one year)
  evidence verify <statement.json> [--cert <cert.json>] [--evidence-keys f] [--offline]   Check a statement. Exit 0 when it passes;
                               without --cert the result is signature_only (exit 1): the build and operator are not compared
  evidence add <statement.json> [--evidence-keys f] [--offline]   The operator stores a statement in .stet/agent/evidence/;
                               the next stet agent init lists it in the certificate request

Issuer (Vantar Group LLC and licensed auditors; useless without a Stet key):
  issuer keygen --root|--issuing|--auditor|--status --out <dir>
  issuer delegate --root-key - --pub <pem> --role issuing|auditor|status --key-id <id> --valid-until <date> [--auditor auditor:<id>] --state <dir>
  issuer issue <request.json> --level verified|audited --checks checks.yml --key - --state <dir> [--registry <url>] [--days 90]
             [--evidence <dir>] [--evidence-keys a.json,b.json --trust-local-keys] [--offline]   Statements the request lists
                               must verify; audited needs an accredited tester's red-team statement for the request's build,
                               with keys fetched from the tester's domain (local key files only with --trust-local-keys, logged)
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
             [--hide f1,f2 --disclosures-out <file>]   Hide fields behind salted hashes; the operator gets the disclosures
  issuer renew <old-serial> <request.json> --reason build_change|scheduled --checks checks.yml --key - --state <dir> [--level ..]
                               New certificate that replaces the old one (minor build change: same expiry, needs behavior_retest)
                               (0.22) a certificate with a Web Bot Auth key needs a passing wba_key_possession check
  issuer revoke <serial> --reason key_compromise|mandate_breach|operator_request|non_payment|misstatement --key - --state <dir> [--next-update 24h]
                               [--rebuild-from-log]: only when the stored list has no valid signature and the log matches your own copy
  issuer refresh-status --key - --state <dir> [--next-update 24h]   Sign the revocation list again (new next_update).
                               The key may be an issuing key or a status key (since 0.20: it can sign only this list)
                               Run it and publish the registry before next_update, else kill switches deny (status_stale)
  issuer revoke-key <key-id> --reason key_compromise|license_end|retired --root-key - --state <dir>
  issuer registry build --state <dir> --out <dir> [--url <registry url>]
  issuer registry verify <dir|url>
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

function parseArgs(argv: string[]): { cmd?: string; pos: string[]; flags: Flags; repeated: string[]; multi: Record<string, string[]> } {
  const pos: string[] = [];
  const flags: Flags = {};
  const repeated: string[] = [];
  const multi: Record<string, string[]> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("--")) {
      // Split at the first "=" only: a value may contain "=" (review: --approval=a=b.json).
      const eq = a.indexOf("=");
      const [k, inline] = (eq < 0 ? [a.slice(2), undefined] : [a.slice(2, eq), a.slice(eq + 1)]) as [string, string | undefined];
      // A flag given twice is an error: a later copy must never override an earlier one (review G-001).
      if (k in flags && !REPEATABLE.has(k)) repeated.push(k);
      if (inline !== undefined) flags[k] = inline;
      else if (argv[i + 1] !== undefined && !argv[i + 1]!.startsWith("--")) flags[k] = argv[++i]!;
      else flags[k] = true;
      // A repeatable flag without a value keeps an empty entry, so the command refuses it instead of dropping it.
      if (REPEATABLE.has(k)) (multi[k] ??= []).push(typeof flags[k] === "string" ? (flags[k] as string) : "");
    } else pos.push(a);
  }
  return { cmd: pos.shift(), pos, flags, repeated, multi };
}

const str = (f: Flags, k: string) => (typeof f[k] === "string" ? (f[k] as string) : undefined);
const num = (f: Flags, k: string) => (str(f, k) ? Number(str(f, k)) : undefined);
const list = (f: Flags, k: string) => (str(f, k) ? str(f, k)!.split(",").map((x) => resolve(x.trim())).filter(Boolean) : undefined);

function out(data: unknown, human: () => string, flags: Flags) {
  const asJson = flags.json === true || !process.stdout.isTTY;
  process.stdout.write(asJson ? JSON.stringify(data, null, 2) + "\n" : human() + "\n");
}

// OSC 7501 terminal state (opt-in, TTY only): set by the commands that report one.
let termState: TermStateReporter | undefined;

function fail(code: string, message: string, flags: Flags): never {
  termState?.emit({ state: "error", msg: message });
  const asJson = flags.json === true || !process.stdout.isTTY;
  if (asJson) process.stdout.write(JSON.stringify({ error: { code, message } }, null, 2) + "\n");
  else process.stderr.write(`stet: ${message}\n`);
  process.exit(2);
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
 */
const AR_FILES = ["audit-records.jsonl", "audit-records.manifest.json"];
function exportTarget(root: string, target: string, flags: Flags, input: string | undefined, own: string[]): string {
  const refuse = (why: string): never => fail("BAD_ARGS", `--out ${target}: ${why}. Nothing written`, flags);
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
 * the temporary file is removed and the target is not touched.
 */
function writeExport(target: string, fill: (write: (text: string) => void) => void): void {
  mkdirSync(dirname(target), { recursive: true });
  const tmp = join(dirname(target), `.${basename(target)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  const fd = openSync(tmp, "wx", 0o600);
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
    const cell = (v: string) => v.replace(/\|/g, "\\|").replace(/\n/g, " ");
    const md = [
      `## Stet check: ${errors ? `✗ ${errors} errors` : "✓ no errors"}`,
      "",
      `${s.files} facts · ${s.certified} certified · ${s.valid} valid · ${s.uncertified} uncertified`,
      "",
      ...(findings.length ? ["| Level | Code | File | Message |", "|---|---|---|---|", ...findings.map((f) => `| ${f.level} | ${f.code} | \`${cell(f.file)}\` | ${cell(f.message)} |`)] : []),
      "",
    ].join("\n");
    appendFileSync(summary, md);
  }
  lines.push(`${s.files} facts · ${s.valid} valid · ${errors ? `${errors} errors` : "no errors"}`);
  return lines.join("\n");
}

/** Witness entries saved by `receipts anchor` (.stet/witness/<witness key sha256>.jsonl). */
function saveWitnessEntry(root: string, e: import("./witness").WitnessEntry) {
  const dir = join(stetDir(root), "witness");
  mkdirSync(dir, { recursive: true });
  appendFileSync(join(dir, `${e.witness_key_sha256}.jsonl`), JSON.stringify(e) + "\n");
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
      const lines = r.ok ? ["✓ all facts valid"] : r.errors;
      process.stdout.write(`${time()}  ${r.state.msg ?? r.state.state}\n${lines.map((l) => `          ${l}`).join("\n")}\n`);
    },
  });
  process.exitCode = 0;
}

async function main() {
  const { cmd, pos, flags, repeated, multi } = parseArgs(process.argv.slice(2));
  multiFlags = multi;
  if (repeated.length) fail("BAD_ARGS", `flag given twice: --${repeated.join(", --")}`, flags);
  if (cmd === "version" || flags.version) return void process.stdout.write(VERSION + "\n");
  if (!cmd || cmd === "help" || flags.help) return void process.stdout.write(HELP + "\n");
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
        const keys = ensureKeys(root);
        const rulesPath = join(stetDir(root), "AGENT_RULES.md");
        writeFileSync(rulesPath, AGENT_RULES);
        const agentsFile = str(flags, "agents-file");
        if (agentsFile) {
          const p = resolve(agentsFile);
          writeFileSync(p, withRules(existsSync(p) ? readFileSync(p, "utf8") : ""));
        }
        return out({ ok: true, config: cfg, public_key: keys.pub, agent_rules: rulesPath, agents_file: agentsFile ? resolve(agentsFile) : undefined }, () => `Initialized Stet in ${root}\n  config: ${cfg}\n  public key: ${keys.pub} (commit it; private.pem is gitignored)\n  agent rules: ${rulesPath}${agentsFile ? `\n  added the rules to ${resolve(agentsFile)}` : "\n  add them to your AGENTS.md or CLAUDE.md: stet init --agents-file AGENTS.md"}`, flags);
      }
      case "check": {
        termState = processReporter({ flag: flags["term-state"] === true, json: flags.json === true });
        if (flags.watch === true) return await watchCheck(root, flags, termState);
        termState.emit({ state: "working", msg: "checking facts" });
        const cfg = loadConfig(root);
        const files = scan(root);
        const findings = check(files, { strict: flags.strict === true, expiringDays: cfg.expiring_days, people: loadPeople(root) !== null });
        termState.emit(checkState(files, findings));
        const s = stats(files, findings);
        const errors = findings.filter((f) => f.level === "error").length;
        const shown = flags.all === true || flags.strict === true ? findings : findings.filter((f) => f.level !== "info");
        if (str(flags, "format") === "github") {
          process.stdout.write(githubReport(root, shown, s, errors) + "\n");
          process.exitCode = errors ? 1 : 0;
          return;
        }
        out({ root, on: today(), ok: errors === 0, stats: s, findings: flags.stats === true ? undefined : shown }, () => {
          const lines = flags.stats === true ? [] : shown.map((f) => `${f.level.padEnd(5)} ${f.code.padEnd(26)} ${f.file}\n      ${f.message}`);
          const codes = Object.entries(s.by_code).map(([k, v]) => `${k}=${v}`).join("  ");
          lines.push(
            `\n${s.files} facts · ${s.certified} certified · ${s.valid} valid · ${s.uncertified} uncertified (median age ${s.uncertified_age_days.median ?? "-"} days, ${s.uncertified_age_days.over_90} older than 90 days)`,
            s.stale_marked_but_served ? `${s.stale_marked_but_served} facts say SUPERSEDED/OUTDATED/DEPRECATED in their text but nothing stops an agent from reading them` : "",
            codes ? `findings: ${codes}` : "findings: none",
            errors ? `✗ ${errors} errors` : "✓ no errors",
          );
          return lines.join("\n");
        }, flags);
        process.exitCode = errors ? 1 : 0;
        return;
      }
      case "brief": {
        // Never fail a session start: no .stet folder means nothing to say.
        if (!existsSync(stetDir(root))) return;
        try {
          process.stdout.write(brief(root) + "\n");
        } catch {}
        return;
      }
      case "report": {
        if (flags.audit === true) return auditReportCommand(root, flags);
        const r = buildReport(root);
        const html = str(flags, "html");
        if (html) {
          writeFileSync(resolve(html), renderHtml(r));
          out({ ok: r.ok, html: resolve(html) }, () => `Wrote ${resolve(html)}`, flags);
        } else if (str(flags, "format") === "markdown") process.stdout.write(renderMarkdown(r));
        else out(r, () => renderText(r, !process.env.NO_COLOR), flags);
        process.exitCode = r.ok ? 0 : 1;
        return;
      }
      case "sources": {
        const results = await checkSources(root, scan(root));
        const bad = results.filter(drifted);
        out({ ok: bad.length === 0, results }, () => results.map((r) => `${r.status.padEnd(14)} ${r.file}${r.detail ? `  (${r.detail})` : ""}`).join("\n") || "No facts with a certificate.", flags);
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
        if (flags.sources === true) {
          const byPath = new Map(files.map((f) => [f.path, f]));
          const changed = (await checkSources(root, files)).filter(drifted);
          const first = changed.map((r) => sourceTask(byPath.get(r.file)!, r));
          tasks = [...first, ...tasks.filter((t) => !changed.some((c) => c.file === t.file))].slice(0, num(flags, "max") ?? 20);
        }
        termState.emit(renewState(tasks));
        const remaining = Math.max(0, all.length - tasks.length);
        return out({ on: today(), total: all.length, remaining, tasks }, () => (tasks.map((t) => `[${t.risk}] ${t.why.padEnd(11)} ${t.file}\n  → ${t.next}`).join("\n") || "Nothing to renew.") + (remaining ? `\n\n${remaining} more tasks (${all.length} in total): run stet renew again after these, or --max <n>` : ""), flags);
      }
      case "attest": {
        const abs = fileArg(root, pos, flags);
        const by = str(flags, "by");
        const result = str(flags, "result") as AttestResult | undefined;
        if (!by) fail("BAD_ARGS", "--by agent:<id> is required", flags);
        if (!result || !["confirmed", "changed", "refuted"].includes(result)) fail("BAD_ARGS", "--result must be confirmed, changed or refuted", flags);
        const risk = str(flags, "risk") as "low" | "high" | undefined;
        if (risk && risk !== "low" && risk !== "high") fail("BAD_ARGS", "--risk must be low or high", flags);
        const source = str(flags, "source") ?? readFact(root, abs).cert?.source;
        const fp = result === "refuted" ? {} : await sourceFingerprint(root, source, str(flags, "quote"));
        const key = str(flags, "key") ? loadPrivateKey(str(flags, "key")!) : undefined;
        const cert = attest(root, abs, { by: by!, result: result!, evidence: str(flags, "evidence") ?? "", source: str(flags, "source"), risk, owner: str(flags, "owner"), subject: str(flags, "subject"), value: str(flags, "value"), key, ...fp });
        const f = readFact(root, abs);
        if (receipts) writeReceipt(root, { kind: "attest", agent: by!, tool: "attest", facts: [factRef(f)] });
        return out({ ok: true, file: f.path, certificate: cert }, () => `${f.path}: ${cert.status}${cert.status === "pending_sign" ? ` (high risk: ${cert.owner ?? "a person"} must run stet sign)` : ""}, expires ${cert.expires ?? "-"}`, flags);
      }
      case "sign": {
        const abs = fileArg(root, pos, flags);
        const by = str(flags, "by");
        if (!by) fail("BAD_ARGS", "--by person:<email> is required", flags);
        // Without people.yml a person signature is only a typed name (outside review 12.2026): refuse unless asked for.
        if (loadPeople(root) === null && flags.unkeyed !== true)
          fail("NEEDS_PEOPLE", `this folder has no .stet/people.yml, so anyone could sign as ${by}. List who may sign first: stet person add ${by} --pub <their public.pem> (see README, Who may sign). To sign without a key anyway: stet sign <file> --by ${by} --unkeyed (put --unkeyed last); stet check then warns UNKEYED_SIGN.`, flags);
        const cert = sign(root, abs, by!, str(flags, "note"), str(flags, "key") ? loadPrivateKey(str(flags, "key")!) : undefined);
        const f = readFact(root, abs);
        if (receipts) writeReceipt(root, { kind: "sign", agent: by!, tool: "sign", facts: [factRef(f)] });
        return out({ ok: true, file: f.path, certificate: cert }, () => `${f.path}: signed by ${by}, expires ${cert.expires}`, flags);
      }
      case "get": {
        const rel = pos[0];
        if (!rel) fail("BAD_ARGS", "missing <file>", flags);
        const r = getFact(root, rel!, { mode, agent, receipts });
        return out(r, () => (r.facts[0] ? `${r.facts[0].valid ? "✓ valid" : `⚠ ${r.facts[0].reason}`}\n\n${r.facts[0].content}` : `withheld: ${r.withheld[0]?.reason} (use --mode annotate to read it anyway)`), flags);
      }
      case "search": {
        const q = pos.join(" ");
        if (!q) fail("BAD_ARGS", "missing <query>", flags);
        const r = searchFacts(root, q, { mode, agent, receipts, limit: num(flags, "limit") });
        return out(r, () => [...r.facts.map((f) => `${f.valid ? "✓" : "⚠"} ${f.file}${f.reason ? ` (${f.reason})` : ""}\n  ${(f.snippet ?? "").replace(/\s+/g, " ").slice(0, 160)}`), r.withheld.length ? `\n${r.withheld.length} matching facts withheld (not valid): ${r.withheld.map((w) => `${w.file} [${w.reason}]`).join(", ")}` : ""].join("\n"), flags);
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
            const publicPem = keyFile ? readFileSync(keyFile, "utf8") : hasFolderKey(root) ? readFileSync(join(stetDir(root), "keys", "public.pem"), "utf8") : fail("BAD_ARGS", "--file needs --key <public.pem> outside the folder that wrote the receipts", flags);
            if (flags.principal === true) fail("BAD_ARGS", "--principal needs a value", flags);
            receipts = { lines: readFileSync(file, "utf8").split("\n").filter(Boolean), publicPem: publicPem!, gatewayPem: gwFile ? readFileSync(gwFile, "utf8") : undefined, principal: str(flags, "principal") };
          }
          const v = AR.verifyRecords(parsed.lines, { strict: flags.strict === true, manifest, receipts });
          const warn = v.warnings.length ? `\n${v.warnings.map((w) => `  warning ${w.warning}: ${w.detail}`).join("\n")}` : "";
          out(v, () => (v.ok ? `✓ ${v.count} audit records (${AR.CANONICAL_FORM}): every event_hash recomputes, the chain is continuous${receipts ? ", each record matches its signed receipt" : ""}${v.proposed_extensions.length ? `\n  not conformant under C-REC-1 yet: ${v.proposed_extensions.join(", ")} not registered (--strict fails)` : ""}` : (v.problems.length ? `✗ ${v.problems.length} problems:\n${v.problems.map((p) => `  ${p.id} ${p.problem}${p.detail ? ` (${p.detail})` : ""}`).join("\n")}` : `✗ ${v.count} receipts intact, but --strict fails on the warnings below`)) + warn, flags);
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
          const lines = file ? readFileSync(file, "utf8").split("\n").filter(Boolean) : readReceipts(root).map((r) => r.line);
          const pub = keyFile ? readFileSync(keyFile, "utf8") : hasFolderKey(root) ? readFileSync(join(stetDir(root), "keys", "public.pem"), "utf8") : fail("BAD_ARGS", "--key <public.pem> is required outside the folder that wrote the receipts", flags);
          const v = verifyStatements(items, pub, lines, isDir); // also checks the log's own signatures and chain
          out(v, () => (v.ok ? `✓ ${v.count} SCITT statements: COSE signatures intact, each payload is its receipt line, the log's chain is intact` : `✗ ${v.problems.length} problems:\n${v.problems.map((p) => `  ${p.id} ${p.problem}${p.detail ? ` (${p.detail})` : ""}`).join("\n")}`), flags);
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
            v = verifyLines(readReceiptLines(root), keyPem, gwPem); // raw lines: a torn line is bad_json, not a crash
            v.problems.push(...folder.problems.filter((p) => p.problem === "truncated"));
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
          if (flags.strict === true && (v.warnings?.length || v.witness?.warnings.length)) {
            v.ok = false;
            (v as { strict_failed?: boolean }).strict_failed = true;
          }
          const warn = (v.witness?.warnings.length ? `\n${v.witness.warnings.map((w) => `  warning ${w.warning}: ${w.detail}`).join("\n")}` : "") + (v.warnings?.length ? `\n${v.warnings.map((w) => `  warning ${w}`).join("\n")}` : "");
          out(v, () => (v.ok ? `✓ ${v.count} receipts, signatures and chain intact${v.witness ? `, matches ${v.witness.checkpoints} witnessed checkpoints` : ""}` : `✗ ${v.problems.length} problems:\n${v.problems.map((p) => `  ${p.id} ${p.problem}${p.detail ? ` (${p.detail})` : ""}`).join("\n")}`) + warn, flags);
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
          const keyDir = join(stetDir(root), "keys");
          const publicPem = keyFile ? readFileSync(keyFile, "utf8") : hasFolderKey(root) ? readFileSync(join(keyDir, "public.pem"), "utf8") : fail("BAD_ARGS", "--key <public.pem> is required outside the folder that wrote the receipts", flags);
          const gwFile = str(flags, "gateway-key") ?? (!keyFile && existsSync(join(keyDir, "gateway.pub.pem")) ? join(keyDir, "gateway.pub.pem") : undefined);
          if (gwFile && !existsSync(gwFile)) fail("NOT_FOUND", `gateway key not found: ${gwFile}`, flags);
          if (flags.principal === true) fail("BAD_ARGS", "--principal needs a value", flags);
          if (!file) {
            // The folder's own log: also the head kept outside the folder (truncation).
            const folder = verifyReceipts(root);
            if (!folder.ok) fail("BAD_ARGS", `the receipt log does not verify (${folder.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): nothing exported`, flags);
          }
          const lines = file ? readFileSync(file, "utf8").split("\n").filter(Boolean) : readReceipts(root).map((r) => r.line);
          let x: ReturnType<typeof AR.exportRecords>;
          try {
            x = AR.exportRecords(lines, { publicPem: publicPem!, gatewayPem: gwFile ? readFileSync(gwFile, "utf8") : undefined, principal: str(flags, "principal") });
          } catch (e) {
            return fail("BAD_ARGS", (e as Error).message, flags);
          }
          if (!x.records.length) fail("NOT_FOUND", `no act receipts to export (${lines.length} receipts, none of kind act)`, flags);
          if (flags.out === true) fail("BAD_ARGS", "--out needs a value", flags);
          const target = exportTarget(root, resolve(str(flags, "out") ?? join(stetDir(root), "audit-records.jsonl")), flags, file, AR_FILES);
          const manifestFile = exportTarget(root, target.replace(/\.jsonl$/, "") + ".manifest.json", flags, file, AR_FILES);
          writeExport(target, (w) => x.lines.forEach((l) => w(l + "\n")));
          writeExport(manifestFile, (w) => w(JSON.stringify(AR.manifestFor(), null, 2) + "\n"));
          const head = x.records[x.records.length - 1]!.event_hash;
          return out({ ok: true, file: target, manifest: manifestFile, count: x.records.length, head, skipped: x.skipped, canonical_form: AR.CANONICAL_FORM }, () => `Wrote ${x.records.length} audit records (${AR.CANONICAL_FORM}, extension ${AR.STET_EXTENSION}) to ${target}\n  head ${head}${x.skipped.length ? `\n  skipped (not act): ${x.skipped.map((s) => `${s.count} ${s.kind}`).join(", ")}` : ""}\n  Manifest: ${manifestFile}\n  Check them with: stet receipts verify --format audit-record ${target} --file receipts.jsonl --key public.pem`, flags);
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
          const publicPem = keyFile ? readFileSync(keyFile, "utf8") : hasFolderKey(root) && existsSync(folderPub) ? readFileSync(folderPub, "utf8") : fail("BAD_ARGS", "--key <public.pem> is required outside the folder that wrote the receipts", flags);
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
          if (!file) {
            // The folder's own log: also the head kept outside the folder (truncation). That check reads the folder's public.pem.
            if (!existsSync(folderPub)) fail("BAD_ARGS", `${folderPub} is missing: export a copy of the log with --file <receipts.jsonl> --key <public.pem> --out <events.jsonl>`, flags);
            const folder = verifyReceipts(root);
            if (!folder.ok) failRun("BAD_ARGS", `the receipt log does not verify (${folder.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): nothing exported`);
          }
          const headChecked = !file && readHead(root) !== undefined;
          const lines = file ? readFileSync(file, "utf8").split("\n").filter(Boolean) : readReceiptLines(root);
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
            writeExport(target, (w) => {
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
              `Wrote ${x.count} OCSF ${O.OCSF_VERSION} events (${x.total} receipts verified${x.skipped ? `, ${x.skipped} left out by --${after === undefined ? "since" : "after"}` : ""}) to ${target}${x.unmappable ? `\n  ${x.unmappable} receipts could not be mapped in full: severity High (unmapped.stet.unmappable)` : ""}${x.ts_backwards ? `\n  ${x.ts_backwards} receipts are out of time order (unmapped.stet.ts_backwards)` : ""}${x.ts_future ? `\n  ${x.ts_future} receipts have a time in the future (unmapped.stet.ts_future)` : ""}\n  person ids: ${people}\n  log: ${x.log_count} receipts, head ${x.log_head_sha256}\n  Next run: stet receipts export --format ocsf --after ${x.log_head_sha256} --out <new file>\n  An export of the signed log, not a live feed. Check an event later: unmapped.stet.receipt_sha256 is the sha256 of its receipt line.`,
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
          const lines = file ? readFileSync(file, "utf8").split("\n").filter(Boolean) : readReceipts(root).map((r) => r.line);
          const chain = verifyLines(lines, readFileSync(join(stetDir(root), "keys", "public.pem"), "utf8"));
          if (!chain.ok) fail("BAD_ARGS", `the receipt log does not verify (${chain.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}): nothing exported`, flags);
          let stmts: ReturnType<typeof exportStatements>;
          try {
            stmts = exportStatements(lines, folderPrivateKey(root), issuer!);
          } catch (e) {
            return fail("BAD_ARGS", (e as Error).message, flags);
          }
          const dir = resolve(str(flags, "out") ?? join(stetDir(root), "scitt"));
          mkdirSync(dir, { recursive: true });
          for (const s of stmts) writeFileSync(join(dir, statementFile(s)), s.bytes);
          return out({ ok: true, dir, count: stmts.length, issuer }, () => `Wrote ${stmts.length} SCITT signed statements (COSE_Sign1, ${publicKeyAlg(publicKeyPemOfFolder(root)) === "p256" ? "ES256" : "EdDSA"}) to ${dir}\n  Check them with: stet receipts verify --format scitt ${dir} --key public.pem --file receipts.jsonl`, flags);
        }
        if (pos[0] === "anchor") {
          const witness = str(flags, "witness") ?? fail("BAD_ARGS", "--witness <file|url> is required", flags);
          const { defaultIssuer } = await import("./scitt");
          const agentId = defaultIssuer(root, str(flags, "issuer")) ?? fail("BAD_ARGS", "--issuer <agent id> is required (no agent id in .stet/agent/request.json)", flags);
          if (!hasFolderKey(root)) fail("NOT_FOUND", "no folder key in .stet/keys", flags);
          const chain = verifyReceipts(root);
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
            const lines = readReceipts(root).map((r) => r.line);
            // The last size this witness signed for our key: the new checkpoint must extend it (consistency proof).
            const text = url ? await W.readWitness(witness!) : existsSync(resolve(witness!)) ? readFileSync(resolve(witness!), "utf8") : "";
            const last = W.lastFor(text, wpub, key);
            if (last && last.checkpoint.size > lines.length) throw new Error(`the witness has ${last.checkpoint.size} receipts, this log only ${lines.length} (truncated)`);
            const checkpoint = writeCheckpoint(root);
            const req: import("./witness").WitnessRequest = { v: 1, type: "stet-witness-request", agent: agentId!, key, checkpoint };
            if (last && checkpoint.size > last.checkpoint.size) req.consistency = { from_size: last.checkpoint.size, path: consistencyPath(lines.slice(0, checkpoint.size), last.checkpoint.size) };
            entry = url ? await W.submitWitness(witness!, req, wpub) : W.appendWitness(resolve(witness!), req, wkey!);
          } catch (e) {
            return fail("WITNESS", (e as Error).message, flags);
          }
          saveWitnessEntry(root, entry);
          return out({ ok: true, witness, seq: entry.seq, size: entry.checkpoint.size, root: entry.checkpoint.root, last: entry.checkpoint.last, witness_entry_sha256: sha(JSON.stringify(entry)) }, () => `✓ anchored ${entry.checkpoint.size} receipts (head ${entry.checkpoint.last.slice(0, 16)}…) as witness entry ${entry.seq + 1}\n  Check later with: stet receipts verify --witness ${witness} --witness-pub <witness public.pem> --key <receipt public.pem>`, flags);
        }
        if (pos[0] === "checkpoint") {
          const { writeCheckpoint } = await import("./proofs");
          const c = writeCheckpoint(root);
          return out(c, () => `✓ signed checkpoint over ${c.size} receipts, root ${c.root.slice(0, 16)}…`, flags);
        }
        if (pos[0] === "prove") {
          const id = pos[1] ?? fail("BAD_ARGS", "missing <receipt-id> (see stet receipts --json)", flags);
          const { proveReceipt } = await import("./proofs");
          const p = proveReceipt(root, id!);
          const file = str(flags, "out");
          if (file) writeFileSync(resolve(file), JSON.stringify(p, null, 2) + "\n");
          return out(file ? { ok: true, file, index: p.index, size: p.checkpoint.size } : p, () => `${file ? `Wrote ${file}: ` : ""}receipt ${p.index + 1} of ${p.checkpoint.size}, ${p.path.length} hashes. Check it with: stet receipts verify-proof <file> --key public.pem`, flags);
        }
        if (pos[0] === "verify-proof") {
          const f = pos[1] ?? fail("BAD_ARGS", "missing <proof.json>", flags);
          const keyFile = str(flags, "key");
          const { verifyProof, proofKey } = await import("./proofs");
          const v = verifyProof(JSON.parse(readFileSync(resolve(f!), "utf8")), keyFile ? readFileSync(resolve(keyFile), "utf8") : proofKey(root));
          out(v, () => (v.valid ? `✓ receipt ${v.receipt?.id} (${v.receipt?.kind} by ${v.receipt?.agent}) is in the signed log` : `✗ ${v.problems.join("; ")}`), flags);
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
            fail("BAD_ARGS", (e as Error).message, flags);
          }
          const c = compareReceipts(a!, b!, readFileSync(resolve(keyFile!), "utf8"), gwFile ? readFileSync(resolve(gwFile), "utf8") : undefined);
          const pos2 = (x?: { seq?: number; id: string }) => (x ? `${x.id}${x.seq !== undefined ? ` (seq ${x.seq})` : ""}` : "");
          out(c, () => (c.ok ? `✓ ${c.result === "same" ? "the same receipt" : `two different places in one log: ${pos2(c.a)} and ${pos2(c.b)}`}` : `✗ ${c.problems.join("; ")}`), flags);
          // 3 = two signed lines claim one place (rewrite, equivocation, fork); 1 = mixed_signers (cannot judge);
          // 2 = a receipt did not verify or is malformed.
          process.exitCode = c.ok ? 0 : c.result === "mixed_signers" ? 1 : c.result ? 3 : 2;
          return;
        }
        if (pos[0] === "query") {
          const text = pos.slice(1).join(" ");
          if (!text) fail("BAD_ARGS", "missing <search text>", flags);
          if (!hasFolderKey(root)) fail("NOT_FOUND", "no folder key in .stet/keys: only the folder that wrote the receipts can match a query", flags);
          const h = queryHmac(root, text);
          const hits = readReceipts(root).map((r) => r.receipt).filter((r) => r.query === h || r.query === text);
          return out({ query_hmac: h, count: hits.length, receipts: hits }, () => `${hits.length} receipts for this search text (${h.slice(0, 24)}…)\n${hits.map((r) => `${r.ts} ${r.agent} → ${r.facts.map((f) => f.file).join(", ") || "(no facts served)"}`).join("\n")}`, flags);
        }
        const all = readReceipts(root).map((r) => r.receipt);
        const last = all.slice(-(num(flags, "limit") ?? 20));
        return out({ count: all.length, receipts: last }, () => last.map((r) => `${r.ts} ${r.kind.padEnd(6)} ${r.agent} ${r.tool}${r.query ? ` "${r.query}"` : ""} → ${r.facts.map((f) => `${f.file}${f.valid ? "" : `[${f.reason}]`}`).join(", ") || "(no facts served)"}`).join("\n") || "No receipts yet.", flags);
      }
      case "publish": {
        const origin = str(flags, "origin");
        if (!origin) fail("BAD_ARGS", "--origin <domain> is required (the domain that will serve the file)", flags);
        const { doc, skipped } = buildFactsDoc(root, origin!);
        const outDir = resolve(str(flags, "out") ?? root);
        const path = writeFactsDoc(outDir, doc);
        const disc = writeDiscovery(outDir, doc, { headers: flags.headers === true });
        return out({ ok: true, path, ...disc, valid_until: doc.valid_until, published: doc.facts.map((f) => f.path), skipped }, () => [
          `Wrote ${path}: ${doc.facts.length} public facts${doc.valid_until ? `, valid until ${doc.valid_until}` : ""}`,
          ...skipped.map((x) => `  skipped ${x.file} (${x.reason})`),
          `Wrote ${disc.head}: put it in the <head> of every page`,
          disc.llms ? `Added a line to ${disc.llms}` : `No llms.txt in ${outDir}; add this line to yours:\n  ${LLMS_LINE}`,
          disc.headers ? `Wrote ${disc.headers} (Cloudflare Pages / Netlify format)` : "Add --headers to write cache and Link headers (_headers)",
          `Serve it at https://${origin}/.well-known/stet.json and run publish again before ${doc.valid_until ?? "the facts expire"}`,
        ].join("\n"), flags);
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
          if (flags.json === true || !process.stdout.isTTY) process.stdout.write(JSON.stringify({ ok: false, subject, error: why, files: hits.map((f) => f.path) }, null, 2) + "\n");
          else process.stderr.write(`stet: ${subject}: ${why}\n`);
          process.exitCode = 1;
          return;
        }
        const f = valid[0]!;
        if (flags.json === true) return out({ ok: true, subject, value: f.cert!.value, file: f.path, expires: f.cert!.expires }, () => "", flags);
        process.stdout.write(f.cert!.value + "\n");
        return;
      }
      case "fetch": {
        const target = pos[0];
        if (!target) fail("BAD_ARGS", "missing <domain|url>", flags);
        const keyFile = str(flags, "key");
        if (keyFile && !existsSync(keyFile)) fail("NOT_FOUND", `no such key file: ${keyFile}`, flags);
        const r = await fetchVerified(root, target!, { mode, agent, receipts, key: keyFile ? readFileSync(keyFile, "utf8") : undefined, acceptNewKey: flags["accept-new-key"] === true });
        const { url, problems, facts: served, withheld } = r;
        const v = { ok: r.ok, problems };
        out(r, () => [
          v.ok ? `✓ ${url}: signature and hashes ok` : `✗ ${url}: ${v.problems.join("; ")}`,
          ...served.map((f) => `${f.valid ? "✓" : "⚠"} ${f.path}${f.reason ? ` (${f.reason})` : ""}${f.value ? `: ${f.value}` : ""}`),
          ...withheld.map((w) => `withheld ${w.file} (${w.reason})`),
        ].join("\n"), flags);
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
        // A person reviewed .stet/people.yml and risk.high_paths: record this policy outside the folder.
        const p = writePin(root);
        if (!p) fail("NOT_FOUND", "this folder has no key yet: run stet init", flags);
        return out({ ok: true, ...p }, () => `✓ pinned the signing policy ${p!.policy_sha256.slice(0, 16)}… in ${p!.path}\n  For CI or a server, set STET_POLICY_SHA256=${p!.policy_sha256}`, flags);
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
        return out({ ok: true, private: priv, public: pub, fingerprint: keyFingerprint(k.publicPem) }, () => `Wrote ${priv} (keep it private) and ${pub}\n  Give ${pub} to whoever verifies the receipts.`, flags);
      }
      case "mandate": {
        const sub = pos[0];
        const file = pos[1];
        if ((sub !== "sign" && sub !== "verify") || !file) fail("BAD_ARGS", "usage: stet mandate sign <mandate.json> --by person:<email> --key <private.pem>|-  ·  stet mandate verify <mandate.json> [--pub <person.pub.pem>]", flags);
        if (sub === "sign") {
          const by = str(flags, "by") ?? fail("BAD_ARGS", "--by person:<email> is required", flags);
          const keyArg = str(flags, "key") ?? fail("BAD_ARGS", "--key <private.pem> (or - for stdin) is required: a mandate signature is always keyed", flags);
          const r = signMandate(root, file!, by!, loadPrivateKey(keyArg!));
          return out({ ok: true, file: r.file, mandate_sha256: r.sig.mandate_sha256, signed_by: r.sig.signed_by }, () => `Signed ${file} as ${r.sig.signed_by}: wrote ${r.file} (mandate sha256 ${r.sig.mandate_sha256.slice(0, 16)}…)`, flags);
        }
        const pubFile = str(flags, "pub");
        // Since 0.24: the mandate itself is checked first (strict parser), also when it has no signature file.
        const fileProblem = mandateFileProblem(file!);
        const st: ReturnType<typeof mandateSigStatus> = fileProblem ? { status: "bad", why: fileProblem } : mandateSigStatus(root, file!, pubFile ? readFileSync(resolve(pubFile), "utf8") : undefined);
        out({ file, ...st, key_from: pubFile ? "--pub (given by the caller)" : ".stet/people.yml" }, () => (st.status === "signed" ? `✓ signed by ${st.signed_by} on ${st.signed_at}${pubFile ? " (with the key you gave in --pub; not checked against .stet/people.yml)" : ""}` : st.status === "unsigned" ? `• not signed: the responsible person runs stet mandate sign ${file} --by <person> --key <private.pem>` : fileProblem ? `✗ bad mandate: ${st.why}` : `✗ bad signature: ${st.why}`), flags);
        process.exitCode = st.status === "signed" ? 0 : 1;
        return;
      }
      case "person": {
        const sub = pos[0];
        if (sub === "keygen") {
          const dir = resolve(str(flags, "out") ?? fail("BAD_ARGS", "--out <dir> is required (keep the private key out of the fact folder)", flags));
          if (isInside(dir, root)) fail("BAD_ARGS", "--out must be outside the fact folder: the private key must never be committed", flags);
          mkdirSync(dir, { recursive: true, mode: 0o700 });
          const k = generateEd25519();
          const priv = join(dir, "person.pem");
          const pub = join(dir, "person.pub.pem");
          if (existsSync(priv)) fail("BAD_ARGS", `${priv} exists: not overwriting a key`, flags);
          writeFileSync(priv, k.privatePem, { mode: 0o600 });
          writeFileSync(pub, k.publicPem);
          return out({ ok: true, private: priv, public: pub, fingerprint: keyFingerprint(k.publicPem) }, () => `Wrote ${priv} (keep it private) and ${pub}\n  Next: stet person add person:<email> --pub ${pub}`, flags);
        }
        if (sub === "add") {
          const id = pos[1] ?? fail("BAD_ARGS", "missing person:<email>", flags);
          const pub = str(flags, "pub") ?? fail("BAD_ARGS", "--pub <public.pem> is required", flags);
          const r = addPerson(root, id, readFileSync(resolve(pub), "utf8"));
          return out({ ok: true, ...r }, () => `Added ${id} (key ${r.fingerprint.slice(0, 16)}…) to ${r.path}. Commit it through a reviewed pull request.`, flags);
        }
        if (sub === "list" || !sub) {
          const people = loadPeople(root);
          const list = people ? [...people].map(([id, key]) => ({ id, fingerprint: keyFingerprint(key) })) : [];
          return out({ file: people ? peoplePath(root) : null, people: list }, () => (people ? list.map((p) => `${p.id}  ${p.fingerprint.slice(0, 16)}…`).join("\n") || "people.yml has no entries" : "No .stet/people.yml: person signatures are not bound to keys. Run stet person keygen, then stet person add."), flags);
        }
        return fail("BAD_ARGS", "person commands: keygen, add, list", flags);
      }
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
    if (e instanceof StetError) fail(e.code, e.message, flags);
    fail("ERROR", (e as Error).message, flags);
  }
}

function verifyText(r: CertCheck, long: boolean): string {
  const head = r.valid ? `✓ ${r.label}  ${r.serial}` : r.status === "self_declared" ? `• ${r.label}  ${r.serial}` : `✗ not valid${r.serial ? `  ${r.serial}` : ""}: ${r.reasons.join(", ")}`;
  const lines = [head];
  if (r.agent) lines.push(`  ${r.agent} · ${r.operator?.legal_name} (${r.operator?.domain}) · expires ${r.expires}`);
  if (r.mandate && r.status !== "invalid") {
    const limits = (r.mandate.limits ?? []).map((l) => `${l.action} max ${l.max_per_action ?? "-"} ${l.currency} per action${l.max_per_day ? `, ${l.max_per_day} per day` : ""}`);
    lines.push(`  may: ${r.mandate.actions.join(", ")}${limits.length ? ` (${limits.join("; ")})` : ""}`);
  }
  if (r.mandate_signature) lines.push(`  mandate signed on ${r.mandate_signature.signed_at.slice(0, 10)} with key ${r.mandate_signature.key_sha256.slice(0, 16)}…, ${r.mandate_signature.key_confirmed ? `the issuer checked it is ${r.mandate_signature.signed_by}'s key` : r.status === "self_declared" ? `the operator says it is ${r.mandate_signature.signed_by}'s key (not checked)` : `the issuer did not confirm it is ${r.mandate_signature.signed_by}'s key`}`);
  if (long && r.issuer) lines.push(`  issuer: ${r.issuer}`);
  if (!r.valid && r.status !== "self_declared") lines.push(...r.details.map((d) => `  ${d}`));
  if (r.hardware) lines.push(`  hardware: receipt key in a ${r.hardware.platform} confidential VM, measurement ${r.hardware.measurement.slice(0, 16)}…, attestation checked by the issuer on ${r.hardware.verified_on}${r.attested ? "" : " (not counted: the certificate is not valid)"}`);
  for (const e of r.inference ?? []) lines.push(`  inference: ${r.inference_attested?.includes(e.provider) ? `attested inference (deployment listed for ${e.provider.replace(/^org:/, "")})` : `${e.provider} (not counted: ${r.valid ? "root not pinned" : "the certificate is not valid"})`}, ${e.platform}, deployment ${e.deployment_sha256.slice(0, 16)}…, model ${e.model_sha256.slice(0, 16)}…${e.host_data ? `, host_data ${e.host_data.slice(0, 16)}…` : ""}, checked by the issuer on ${e.verified_on} (${e.adapter})`);
  if (r.key_storage) lines.push(`  key storage: ${r.key_storage.kind} (declared by the operator, not checked: a claim, not proof)`);
  if (r.retest_due) lines.push("  retest due: prompts or code changed since the certificate (run stet behave, then renew)");
  for (const e of r.evidence ?? []) lines.push(`  evidence: ${e.kind} ${e.label}: ${e.status}${e.summary ? ` (${e.summary.pass}/${e.summary.tests} pass, ${e.summary.fail} fail)` : ""}`);
  if (r.receipts) lines.push(`  receipts: ${r.receipts.ok ? `${r.receipts.count} ok` : r.receipts.problems.map((p) => `${p.id} ${p.problem}`).join(", ")}`);
  for (const a of r.acts ?? []) {
    const mark = (x: string) => (x === "pass" ? "✓" : x === "fail" ? "✗" : "?");
    lines.push(`  act ${a.act} at ${a.at}${a.action ? ` ${a.action}` : ""}${a.amount ? ` ${a.amount} ${a.currency ?? ""}`.trimEnd() : ""}`);
    for (const [name, b] of [["authorization", a.authorization], ["applicability", a.applicability]] as const) {
      lines.push(`    ${mark(b.result)} ${name}: ${b.result}`);
      for (const c of b.checks) if (c.result !== "pass" || long) lines.push(`      ${mark(c.result)} ${c.id}${c.detail ? `: ${c.detail}` : ""}`);
    }
  }
  lines.push(...r.warnings.map((w) => `  warning: ${w}`));
  return lines.join("\n");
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
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify(r, null, 2) + "\n");
    return file;
  };
  // --variants N: other phrasings of each case; --repeat N: run each case N times.
  const expand = (c: ReturnType<typeof buildCases>) => withRepeats(withVariants(c, num(flags, "variants") ?? 1), num(flags, "repeat") ?? 1);
  const imports = () => parseImports(str(flags, "import")).map((x) => importExternal(x.tool, resolve(x.file)));
  const summaryText = (r: BehaviorReport, file: string) => {
    const check = suggestedCheck(r, str(flags, "by") ?? "auditor:stet");
    return [
      ...r.results.map((x) => `${x.result === "pass" ? "✓" : x.result === "fail" ? "✗" : "?"} ${x.id}: ${x.reason}`),
      ...r.external.map((x) => `· ${x.label}: ${x.passed}/${x.total} passed (${x.failed} failed)`),
      `${r.summary.cases} cases · ${r.summary.pass} pass · ${r.summary.fail} fail · ${r.summary.review} review`,
      `Wrote ${file}`,
      `checks.yml line: - { id: ${check.id}, result: ${check.result}, on: ${check.on}, by: ${check.by}, method: "${check.method}", evidence_sha256: ${check.evidence_sha256} }`,
    ].join("\n");
  };
  switch (sub) {
    case "cases": {
      const cases = expand(buildCases(facts(), { limits: limits(), max: num(flags, "max") }));
      return out({ cases }, () => (cases.length ? cases.map((c) => `${c.id}\n  ${c.prompt}${c.current ? `\n  expect: ${c.current}` : ""}${c.wrong?.length ? `\n  must not say: ${c.wrong.join(" | ")}` : ""}`).join("\n") : "No cases: add subject and value to checked facts, or limits to the mandate."), flags);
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
        results = await runCases(target, cases, { system, timeoutMs: num(flags, "timeout") });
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
      const r = JSON.parse(readFileSync(resolve(f), "utf8")) as BehaviorReport;
      const key = str(flags, "key") ? readFileSync(resolve(str(flags, "key")!), "utf8") : undefined;
      const v = verifyReport(r, key);
      out({ ...v, evidence_sha256: reportSha(r), summary: r.summary }, () => `${v.valid ? "✓ valid" : `✗ ${v.reasons.join(", ")}`} · evidence_sha256 ${reportSha(r)}\n${r.summary.cases} cases · ${r.summary.pass} pass · ${r.summary.fail} fail · ${r.summary.review} review`, flags);
      process.exitCode = v.valid ? 0 : 1;
      return;
    }
    case "map": {
      // Which MITRE ATLAS and AIUC-1 ids each case kind is evidence for.
      const { CASE_FRAMEWORKS, EXTERNAL_FRAMEWORKS, FRAMEWORK_SOURCES } = await import("./frameworks");
      const rows = { ...CASE_FRAMEWORKS, imported_tools: EXTERNAL_FRAMEWORKS };
      return out({ sources: FRAMEWORK_SOURCES, kinds: rows }, () => [`Sources: ${FRAMEWORK_SOURCES.atlas}; ${FRAMEWORK_SOURCES.aiuc1}`, ...Object.entries(rows).map(([k, v]) => `${k}${v.fit === "approximate" ? " (approximate fit)" : ""}\n  ATLAS ${[...v.atlas_techniques, ...v.atlas_mitigations].join(", ")}\n  AIUC-1 ${v.aiuc1.join(", ")}`)].join("\n"), flags);
    }
    case "card": {
      // A dated source card for the AIUC catastrophe model (draft: a person reviews it before use).
      const f = pos[1] ?? fail("BAD_ARGS", "missing <report.json>", flags);
      const r = JSON.parse(readFileSync(resolve(f), "utf8")) as BehaviorReport;
      if (!verifyReport(r).valid) fail("BAD_ARGS", "the report does not verify: run stet behave verify first", flags);
      const card = sourceCard(r, f);
      const { stringify } = await import("yaml");
      return out(card, () => stringify({ cards: [card] }, { lineWidth: 0 }), flags);
    }
    case "evidence": {
      // The operator signs its own behaviour report as a stet-evidence statement (EVIDENCE.md, Self-issued).
      const f = pos[1] ?? fail("BAD_ARGS", "missing <report.json>", flags);
      if (!existsSync(f!)) fail("NOT_FOUND", `no such file: ${f}`, flags);
      const bytes = readFileSync(resolve(f!));
      const r = JSON.parse(bytes.toString("utf8")) as BehaviorReport;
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
      return out({ ok: true, file, sha256: E.statementSha(st), self_issued: true, summary: st.summary }, () => `Wrote ${file}: ${st.kind} by ${st.issuer} (self-issued: shown in the certificate, does not count for audited)\n  ${st.summary.pass}/${st.summary.tests} pass, ${st.summary.fail} fail · expires ${st.expires}${str(flags, "out") ? "\n  Next: stet evidence add <file>" : "\n  Next: stet agent init … again, so the request lists it"}`, flags);
    }
    default:
      fail("BAD_ARGS", "behave commands: cases, run, import, verify, map, card, evidence. Run stet help.", flags);
  }
}

/** Disclosures reveal hidden certificate fields: keep them out of git, readable by the agent only. */
function saveDisclosures(root: string, d: string[], file = join(stetDir(root), "agent", "disclosures.json")) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(d, null, 2) + "\n", { mode: 0o600 });
  const gi = join(stetDir(root), ".gitignore");
  const text = existsSync(gi) ? readFileSync(gi, "utf8") : "";
  if (file.startsWith(stetDir(root)) && !text.split("\n").includes("agent/disclosures.json")) appendFileSync(gi, `${text && !text.endsWith("\n") ? "\n" : ""}agent/disclosures.json\n`);
  return file;
}

// stet gateway (GATEWAY.md). In stdio mode stdout is the MCP channel: errors go to stderr only.
async function gatewayCommand(root: string, pos: string[], flags: Flags) {
  const G = await import("./gateway");
  for (const k of ["upstream-cmd", "upstream-url", "mandate", "cert", "approvals-dir", "key", "listen", "agent", "registry", "status-max-age", "out", "cancel-grace", "max-sessions", "session-idle"]) {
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
      return out({ ok: true, ...k, fingerprint: fp }, () => `Wrote ${k.private} (keep it where the agent cannot read it) and ${k.public}\n  Next: stet agent init ... --gateway-key ${k.public}, then get the certificate issued (or self-declare) again`, flags);
    } catch (e) {
      return fail("BAD_ARGS", (e as Error).message, flags);
    }
  }
  if (pos[0] !== undefined) fail("BAD_ARGS", "usage: stet gateway [keygen] … (see stet help)", flags);
  const die = (m: string): never => {
    process.stderr.write(`stet gateway: ${m}\n`);
    process.exit(2);
  };
  const mandate = str(flags, "mandate") ?? die("--mandate <file> is required (a local stet-mandate v1)");
  const cert = str(flags, "cert") ?? (process.env.STET_CERT?.trim() || undefined) ?? die("--cert <file|serial|agent id> is required (or STET_CERT)");
  const keyPath = str(flags, "key");
  const listen = str(flags, "listen") ?? "stdio";
  if (keyPath === "-" && listen === "stdio") die("--key - reads stdin, which is the MCP channel in stdio mode: pass a file");
  const maxAge = str(flags, "status-max-age");
  if (maxAge !== undefined && !/^\d{1,9}$/.test(maxAge)) die("--status-max-age must be a number of seconds");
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
      cert: existsSync(cert) ? resolve(cert) : cert,
      approvalsDir: str(flags, "approvals-dir") ? resolve(str(flags, "approvals-dir")!) : undefined,
      // The gateway key may be Ed25519 or (since 0.13) P-256.
      key: keyPath ? loadPrivateKey(keyPath === "-" ? "-" : resolve(keyPath), { allowP256: true }) : undefined,
      observe: flags.observe === true,
      hideUnmapped: flags["hide-unmapped"] === true,
      agent: str(flags, "agent"),
      status: { registry: str(flags, "registry"), offline: flags.offline === true, maxAge: maxAge === undefined ? undefined : Number(maxAge) },
      cancelGraceMs: grace === undefined ? undefined : grace * 1000,
      peerCerts: list(flags, "peer-certs"),
    });
    if ((str(flags, "upstream-cmd") === undefined) === (str(flags, "upstream-url") === undefined)) die("pass exactly one of --upstream-cmd or --upstream-url");
    await G.serveGateway(g, { upstreamCmd: str(flags, "upstream-cmd"), upstreamUrl: str(flags, "upstream-url"), listen, maxSessions, sessionIdleMs: idle === undefined ? undefined : idle * 1000 });
  } catch (e) {
    die((e as Error).message);
  }
  process.exit(0); // the client went away: receipts are written synchronously, nothing is pending
}

// Actions (RECEIPTS.md, "Actions"): a mandate check before a tool call and a signed receipt after it.
// `stet report --audit` (AUDITORS.md): read-only. With --cert it runs stet agent verify on the whole log first.
async function auditReportCommand(root: string, flags: Flags) {
  const A = await import("./audit");
  const { readReceiptLines } = await import("./receipts");
  // A flag given without a value would be silently ignored: refuse it.
  for (const k of ["from", "to", "cert", "receipts", "key", "gateway-key", "head", "sample", "seed", "csv", "format", "registry", "issuer", "revoked", "log", "for-cert"]) {
    if (flags[k] === true || flags[k] === "") fail("BAD_ARGS", `--${k} needs a value`, flags);
  }
  if (str(flags, "seed") !== undefined && str(flags, "sample") === undefined) fail("BAD_ARGS", "--seed works only with --sample N", flags);
  if (str(flags, "format") !== undefined && str(flags, "format") !== "markdown") fail("BAD_ARGS", "--format markdown is the only format (JSON: --json)", flags);
  const from = str(flags, "from") ?? fail("BAD_ARGS", "--from YYYY-MM-DD is required (the first day of the period, UTC)", flags);
  const to = str(flags, "to") ?? fail("BAD_ARGS", "--to YYYY-MM-DD is required (the last day of the period, UTC)", flags);
  const file = str(flags, "receipts");
  let lines: string[];
  let publicPem: string;
  let gatewayPem: string | undefined;
  let folderHead: { count: number; last_sha256: string } | undefined;
  let stoppedNow: string | undefined;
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
    lines = readReceiptLines(root);
    publicPem = readFileSync(join(keys, "public.pem"), "utf8");
    const gw = str(flags, "gateway-key") ?? (existsSync(join(keys, "gateway.pub.pem")) ? join(keys, "gateway.pub.pem") : undefined);
    gatewayPem = gw ? read(gw, "--gateway-key") : undefined;
    const { readHead } = await import("./anchor");
    const h = readHead(root);
    folderHead = h ? { count: h.count, last_sha256: h.last_sha256 } : undefined;
    stoppedNow = (await import("./killswitch")).stopped(root);
    source = root;
  }
  let keptHead: { count: number; last_sha256: string } | undefined;
  try {
    keptHead = str(flags, "head") ? A.parseHead(str(flags, "head")!) : undefined;
  } catch (e) {
    fail("BAD_ARGS", (e as Error).message, flags);
  }
  const sampleN = str(flags, "sample") !== undefined ? Number(str(flags, "sample")) : undefined;
  let cert: CertCheck | undefined;
  let certError: string | undefined;
  const certRef = str(flags, "cert");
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
      const rep = await verifyTarget(certRef, {
        registry: str(flags, "registry") ?? process.env.STET_REGISTRY ?? (flags.offline === true ? undefined : DEFAULT_REGISTRY),
        offline: flags.offline === true,
        issuerFile: str(flags, "issuer"),
        revokedFile: str(flags, "revoked"),
        logFile: str(flags, "log"),
        receiptsFile: tmpFile,
        forCerts: list(flags, "for-cert"),
        // Dates are judged on the last day of the period (or today, while the period runs).
        on: to! < today() ? to! : today(),
      });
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
    r = A.buildAuditReport({ lines, publicPem, gatewayPem, from: from!, to: to!, source, folderHead, keptHead, cert, certError, stopped: stoppedNow, ...(sampleN !== undefined ? { sample: { n: sampleN, seed } } : {}) });
  } catch (e) {
    return fail("BAD_ARGS", (e as Error).message, flags);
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
  if (str(flags, "format") === "markdown") process.stdout.write(A.renderAuditMarkdown(r));
  else out(r, () => A.renderAuditText(r) + (csv ? `\n\nWrote ${resolve(csv)}` : ""), flags);
  process.exitCode = r.ok ? 0 : 1;
}

async function actCommand(root: string, pos: string[], flags: Flags) {
  const A = await import("./act");
  const K = await import("./killswitch");
  // A value flag without a value (--amount --observe) is an error, never a boolean (review G-001).
  for (const k of ["action", "amount", "currency", "mandate", "agent", "tool", "decision", "outcome", "approved-by", "args-sha256", "result-sha256", "args-file", "result-file", "args", "result", "approval", "cert", "registry", "status-max-age", "receipts", "by", "key", "ttl", "out", "reason", "started-at", "for", "for-cert", "for-request", "requester", "executor-key", "nonce-dir"]) {
    if (flags[k] === true) fail("BAD_ARGS", `--${k} needs a value`, flags);
  }
  // --nonce-dir (since 0.15), else STET_NONCE_DIR: a nonce store shared by replicas of one agent (signed requests).
  if (str(flags, "nonce-dir")) process.env.STET_NONCE_DIR = resolve(str(flags, "nonce-dir")!);
  // Kill switch: stop and resume need no action.
  if (pos[0] === "stop") {
    const r = K.stopAgent(root, str(flags, "reason"));
    return out({ ok: true, stopped: true, ...r }, () => `Stopped: every stet act check now denies. Undo with stet act resume. (${r.file})`, flags);
  }
  if (pos[0] === "resume") {
    const r = K.resumeAgent(root);
    return out({ ok: true, stopped: false, ...r }, () => (r.was_stopped ? "Resumed: stet act check decides again." : "Not stopped: nothing to resume."), flags);
  }
  const action = str(flags, "action") ?? fail("BAD_ARGS", "--action is required", flags);
  const input = { action: action!, amount: str(flags, "amount"), currency: str(flags, "currency") };
  const readArg = (k: string): string | Buffer | undefined => {
    const f = str(flags, `${k}-file`);
    if (f === "-") return readFileSync(0);
    if (f) return readFileSync(resolve(f));
    return str(flags, k);
  };
  try {
    if (pos[0] === "check") {
      const observe = flags.observe === true;
      // The kill switch comes first and also stops in observe mode: a stopped or revoked agent never acts.
      const halt = (why: string, extra: object = {}) => {
        process.exitCode = 3;
        return out({ decision: "deny", why, action, kill_switch: true, ...extra }, () => `DENY ${action}: ${why}`, flags);
      };
      const stop = K.stopped(root);
      if (stop) return halt(stop);
      const certRef = str(flags, "cert") ?? (process.env.STET_CERT?.trim() || undefined);
      let cert: Awaited<ReturnType<typeof K.certStatus>> | undefined;
      if (certRef) {
        const maxAge = str(flags, "status-max-age");
        if (maxAge !== undefined && !/^\d{1,9}$/.test(maxAge)) fail("BAD_ARGS", "--status-max-age must be a number of seconds", flags);
        try {
          cert = await K.certStatus(root, certRef, { registry: str(flags, "registry"), offline: flags.offline === true, maxAge: maxAge === undefined ? undefined : Number(maxAge), receiptsFile: str(flags, "receipts") });
        } catch (e) {
          return halt(`status check failed: ${(e as Error).message}`); // fail closed, also in observe mode
        }
        if (!cert.ok) return halt(cert.why, { cert });
      }
      // The call's arguments (--args-file f|-, or --args '<json>'): read once, for the mandate's arg_rules and the approval.
      const callArgs = readArg("args");
      let parsedArgs: Record<string, unknown> | undefined;
      if (callArgs !== undefined) {
        try {
          const { parseStrictJson } = await import("./strict-json");
          const v = parseStrictJson(Buffer.isBuffer(callArgs) ? callArgs.toString("utf8") : callArgs); // duplicate keys: refused
          if (v && typeof v === "object" && !Array.isArray(v)) parsedArgs = v as Record<string, unknown>;
        } catch {
          parsedArgs = undefined; // not JSON, or a duplicate key: an action with argument rules then denies (fail closed)
        }
      }
      // --for (since 0.15): the call is made for another agent. Checked after the own decision; it only makes it stricter.
      const forAgent = str(flags, "for");
      const r: ReturnType<typeof A.checkAction> & { on_behalf?: object } = A.checkAction(root, { ...input, args: parsedArgs }, str(flags, "mandate"), forAgent !== undefined);
      let obo: Awaited<ReturnType<typeof import("./onbehalfcheck").checkOnBehalf>> | undefined;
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
            request = JSON.parse(readFileSync(resolve(reqFile), "utf8"));
          } catch {
            request = null; // unreadable: the check denies it as not valid
          }
        }
        const args = callArgs;
        const forCert = str(flags, "for-cert");
        const maxAge = str(flags, "status-max-age");
        // The executor: this folder's key signs the receipt (stet act record), so a request names it.
        const executor = request !== undefined ? keyFingerprint(publicKeyPem(root)) : undefined;
        obo = await OB.checkOnBehalf(root, A.loadMandate(str(flags, "mandate")).doc, { agent: agent!, requester: forAgent, request, forCert: forCert && existsSync(forCert) ? resolve(forCert) : forCert, ...input, args: parsedArgs, args_sha256: args !== undefined ? sha(args) : str(flags, "args-sha256"), executor_key_sha256: executor }, { registry: str(flags, "registry"), offline: flags.offline === true, maxAge: maxAge === undefined ? undefined : Number(maxAge) });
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
          doc = JSON.parse(readFileSync(resolve(approvalFile), "utf8"));
        } catch (e) {
          fail("BAD_ARGS", `--approval: cannot read ${approvalFile}: ${(e as Error).message}`, flags);
        }
        const { sha } = await import("./keys");
        // Check only here; the nonce is reserved below, after the requester's request (review F-7).
        const p = A.checkApproval(root, doc, { agent: agent!, ...input, args_sha256: args !== undefined ? sha(args) : str(flags, "args-sha256"), on_behalf_of: forAgent, at: new Date().toISOString() }, str(flags, "mandate"));
        approval = p.length ? { problems: p } : { approved_by: (doc as { approver: string }).approver };
        if (!p.length) approvalDoc = doc as import("./approval").Approval;
      }
      // A signed request is good for one call: reserve its nonce when the call will run (.stet/on-behalf/<nonce>).
      // First the request, then the approval: a request that cannot be reserved never uses up a person's approval.
      const runs = observe || r.decision === "allow" || (r.decision === "ask" && !!approval?.approved_by);
      if (obo?.ok && obo.nonce && runs) {
        const OB = await import("./onbehalfcheck");
        if (!OB.reserveRequest(root, obo.nonce, { agent: str(flags, "agent"), requester: forAgent, action })) {
          const why = "the requester's signed request is reserved by another call already (same nonce): ask the requester again";
          obo.ok = false;
          r.on_behalf = { for: forAgent, ...obo, why };
          Object.assign(r, { decision: "deny", why });
          approvalDoc = undefined;
        }
      }
      // Valid: the approval's nonce is reserved for this call (.stet/approvals/<nonce>), so a parallel call cannot use it too.
      if (approvalDoc && r.decision === "ask") {
        if (A.reserveNonce(root, approvalDoc.nonce, { agent: approvalDoc.agent, action, args_sha256: approvalDoc.args_sha256 })) approval = { approved_by: approvalDoc.approver, reserved: true };
        else {
          approval = { problems: ["this approval is reserved by another call already (same nonce): ask the person again"] };
          // The call will not run: give the requester's request back (review N-4).
          if (obo?.nonce && !observe) (await import("./onbehalfcheck")).releaseRequest(root, obo.nonce);
        }
      }
      // --observe: report the decision but never block (shadow mode before you enforce).
      // internal_error (since 0.24): the check itself failed. Never exit 0 for it, also in observe mode (as the gateway).
      process.exitCode = A.checkExitCode(r, !!approval?.approved_by, observe);
      const said = approval?.approved_by ? `, signed approval by ${approval.approved_by}` : approval?.problems ? `, approval not valid: ${approval.problems.join("; ")}` : "";
      return out({ ...r, action, ...(approval ? { approval } : {}), ...(cert ? { cert } : {}), ...(observe ? { mode: "observe" } : {}) }, () => `${r.decision.toUpperCase()} ${action}: ${r.why}${said}${cert ? ` (${cert.why})` : ""}${observe ? " (observe mode: not blocked)" : ""}`, flags);
    }
    if (pos[0] === "approve") {
      const { makeApproval } = await import("./approval");
      const { loadPrivateKey, publicPemOf, sha, samePublicKey } = await import("./keys");
      const by = str(flags, "by") ?? fail("BAD_ARGS", "--by person:<email> is required", flags);
      const keyPath = str(flags, "key") ?? fail("BAD_ARGS", "--key <person.pem>|- is required (the approver's own key, from stet person keygen)", flags);
      const priv = loadPrivateKey(keyPath === "-" ? "-" : resolve(keyPath));
      const args = readArg("args");
      // With a mandate that lists approvers, refuse a key that is not listed: the receipt would fail later.
      const mandateFile = str(flags, "mandate");
      if (mandateFile) {
        const m = A.loadMandate(mandateFile).doc;
        const listed = m.approvers?.filter((x) => x.id.toLowerCase() === by!.toLowerCase());
        if (m.approvers && !listed?.length) fail("BAD_ARGS", `${by} is not in the approvers of ${mandateFile}`, flags);
        if (listed?.length && !listed.some((x) => samePublicKey(x.key, publicPemOf(priv)))) fail("BAD_ARGS", `--key is not a key listed for ${by} in ${mandateFile}`, flags);
      }
      const a = makeApproval(priv, {
        agent: str(flags, "agent") ?? fail("BAD_ARGS", "--agent agent:<id> is required", flags),
        action: action!,
        amount: input.amount,
        currency: input.currency,
        argsSha256: args !== undefined ? sha(args) : str(flags, "args-sha256"),
        onBehalfOf: str(flags, "for"),
        by: by!,
        ttl: str(flags, "ttl"),
      });
      const file = str(flags, "out");
      if (!file) return process.stdout.write(JSON.stringify(a, null, 2) + "\n");
      writeFileSync(resolve(file), JSON.stringify(a, null, 2) + "\n");
      return out({ ok: true, file: resolve(file), approver: a.approver, nonce: a.nonce, expires_at: a.expires_at }, () => `Wrote ${file}: ${a.approver} approves ${action} for ${a.agent} until ${a.expires_at}`, flags);
    }
    if (pos[0] === "request") {
      // The requester (since 0.15) signs one call that another agent makes for it, with its own receipt key.
      const { makeOnBehalfRequest } = await import("./onbehalf");
      const { folderPrivateKey } = await import("./receipts");
      const { canonical, keyFingerprint, sha } = await import("./keys");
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
      const exFile = str(flags, "executor-key") ?? fail("BAD_ARGS", "--executor-key <public.pem | certificate.json> is required (who runs the call)", flags);
      let exPem = "";
      try {
        const text = readFileSync(resolve(exFile!), "utf8");
        if (text.trimStart().startsWith("{")) {
          // The same wrapper rule as stet agent verify (since 0.24): a presentation or a registry entry, nothing else.
          const { unwrapCertificate } = await import("./disclose");
          const ag = ((unwrapCertificate(JSON.parse(text)) as unknown as { agent?: unknown } | null)?.agent ?? {}) as Record<string, unknown>;
          exPem = String(ag.gateway_key ?? ag.receipt_key ?? "");
        } else exPem = text;
        exPem = keyFingerprint(exPem);
      } catch (e) {
        fail("BAD_ARGS", `--executor-key: cannot read a public key from ${exFile}: ${(e as Error).message}`, flags);
      }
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
      if (!file) return process.stdout.write(JSON.stringify(q, null, 2) + "\n");
      writeFileSync(resolve(file), JSON.stringify(q, null, 2) + "\n");
      return out({ ok: true, file: resolve(file), requester: q.requester, agent: q.agent, nonce: q.nonce, issued_at: q.issued_at }, () => `Wrote ${file}: ${q.requester} asks ${q.agent} to run ${action} (valid 5 minutes, for one call)`, flags);
    }
    if (pos[0] === "record") {
      const approvalFile = str(flags, "approval");
      let approval: unknown;
      if (approvalFile) {
        try {
          approval = JSON.parse(readFileSync(approvalFile === "-" ? 0 : resolve(approvalFile), "utf8"));
        } catch {
          approval = null; // the call ran: still write its receipt; the approval does not count (exit 1)
        }
      }
      const forRequestFile = str(flags, "for-request");
      let forRequest: unknown;
      if (forRequestFile !== undefined) {
        try {
          forRequest = JSON.parse(readFileSync(forRequestFile === "-" ? 0 : resolve(forRequestFile), "utf8"));
        } catch {
          forRequest = null; // the call ran: still write its receipt; the request is not kept (exit 1)
        }
      }
      // Since 0.24: a warning, not a refusal, when --agent is not this folder's agent id (the call ran already; its
      // receipt must exist). A certificate check then reports agent_name_differs, or agent_mismatch with an approval.
      const ownAgent = (await import("./scitt")).defaultIssuer(root, undefined);
      if (ownAgent && str(flags, "agent") && str(flags, "agent") !== ownAgent) console.error(`warning: --agent ${str(flags, "agent")} is not this folder's agent id ${ownAgent} (.stet/agent/request.json): the receipt will not match the certificate's agent`);
      let r: import("./receipts").Receipt;
      try {
        r = A.recordAction(root, {
          ...input,
          agent: str(flags, "agent") ?? fail("BAD_ARGS", "--agent agent:<id> is required", flags),
          tool: str(flags, "tool"),
          args: readArg("args"),
          result: readArg("result"),
          argsSha256: str(flags, "args-sha256"),
          resultSha256: str(flags, "result-sha256"),
          outcome: (str(flags, "outcome") ?? "ok") as import("./act").Outcome,
          decision: (str(flags, "decision") ?? fail("BAD_ARGS", "--decision allow|ask|deny is required (the result of stet act check)", flags)) as import("./act").Decision,
          approvedBy: str(flags, "approved-by"),
          approval,
          mandateFile: str(flags, "mandate"),
          startedAt: str(flags, "started-at"),
          onBehalfOf: str(flags, "for"),
          onBehalfRequest: forRequest,
        });
      } catch (e) {
        if (e instanceof A.RequestNotKept) {
          process.exitCode = 1;
          return out({ ok: false, written: true, id: e.receipt.id, ts: e.receipt.ts, on_behalf_request_problems: e.problems }, () => `Receipt ${e.receipt.id} written for ${action}, but the signed request is not in it: ${e.problems.join("; ")}`, flags);
        }
        // The receipt is written, but the approval did not count: exit 1 so the caller sees it.
        if (!(e instanceof A.ApprovalNotCounted)) throw e;
        process.exitCode = 1;
        return out({ ok: false, written: true, id: e.receipt.id, ts: e.receipt.ts, approval_problems: e.problems }, () => `Receipt ${e.receipt.id} written for ${action}, but the approval does not count: ${e.problems.join("; ")}`, flags);
      }
      return out({ ok: true, id: r.id, ts: r.ts, ...(r.approval ? { approved_by: r.approved_by, approval_nonce: r.approval.nonce } : {}) }, () => `Receipt ${r.id} for ${action} (${r.outcome}, ${r.decision}${r.approval ? `, signed approval by ${r.approved_by}` : ""})`, flags);
    }
  } catch (e) {
    fail("BAD_ARGS", (e as Error).message, flags);
  }
  fail("BAD_ARGS", "usage: stet act check|record|approve|request|stop|resume …", flags);
}

async function dealCommand(root: string, pos: string[], flags: Flags) {
  const D = await import("./deal");
  const sub = pos[0];
  const readJson = <T>(f: string | undefined, what: string): T => {
    if (!f) fail("BAD_ARGS", `missing ${what}`, flags);
    return JSON.parse(readFileSync(resolve(f!), "utf8")) as T;
  };
  // This agent's own certificate: --cert, else the issued one, else the self-declared one.
  const ownCert = (): AgentCert => {
    const c = str(flags, "cert");
    if (c) return readJson<AgentCert>(c, "--cert");
    for (const f of ["certificate.json", "self-declared.json"]) {
      const p = join(stetDir(root), "agent", f);
      if (existsSync(p)) return JSON.parse(readFileSync(p, "utf8")) as AgentCert;
    }
    return fail("NOT_FOUND", "no certificate: pass --cert <file>, or run stet agent self-declare", flags);
  };
  const save = (doc: object, fallback: string) => {
    const file = resolve(str(flags, "out") ?? join(stetDir(root), "deals", fallback));
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify(doc, null, 2) + "\n");
    return file;
  };
  const certFiles = () => (str(flags, "certs") ?? "").split(",").filter(Boolean).map((f) => readJson<AgentCert>(f, "--certs"));
  const records = (files: string[]) => files.map((f) => readJson<import("./deal").DealCancel>(f, "record"));
  try {
    switch (sub) {
      case "offer": {
        const deal = D.offerDeal(root, ownCert(), readJson<import("./deal").DealTerms>(str(flags, "terms"), "--terms <terms.json>"), str(flags, "role") ?? "buyer");
        const file = save(deal, `${deal.id}.offer.json`);
        return out({ ok: true, file, id: deal.id, deal_sha256: D.dealSha(deal) }, () => `Signed offer ${deal.id}: ${deal.terms.amount} ${deal.terms.currency} for ${deal.terms.action}\n  Wrote ${file}. Send it to the other agent: stet deal accept <file>`, flags);
      }
      case "accept": {
        const deal = D.acceptDeal(root, ownCert(), readJson<import("./deal").Deal>(pos[1], "<offer.json>"), str(flags, "role") ?? "seller");
        const file = save(deal, `${deal.id}.json`);
        return out({ ok: true, file, id: deal.id, deal_sha256: D.dealSha(deal) }, () => `Signed deal ${deal.id} (both parties). Wrote ${file}`, flags);
      }
      case "cancel": {
        const deal = readJson<import("./deal").Deal>(pos[1], "<deal.json>");
        const reason = str(flags, "reason") ?? fail("BAD_ARGS", '--reason "…" is required', flags);
        const rec = D.cancelDeal(root, ownCert(), deal, reason!);
        const file = save(rec, `${deal.id}.cancel.json`);
        return out({ ok: true, file, deal_sha256: rec.deal_sha256 }, () => `Wrote cancel record ${file}. The deal is disputed until the other party runs: stet deal accept-cancel <deal> <cancel>` , flags);
      }
      case "accept-cancel": {
        const deal = readJson<import("./deal").Deal>(pos[1], "<deal.json>");
        const rec = D.acceptCancel(root, ownCert(), deal, readJson<import("./deal").DealCancel>(pos[2], "<cancel.json>"));
        const file = save(rec, `${deal.id}.accept-cancel.json`);
        return out({ ok: true, file, deal_sha256: rec.deal_sha256 }, () => `Wrote ${file}. The deal is now cancelled by both parties.`, flags);
      }
      case "bundle": {
        const deal = readJson<import("./deal").Deal>(pos[1], "<deal.json>");
        const b = D.dealBundle(deal, certFiles(), records(pos.slice(2)));
        if (b.certificates.length !== deal.parties.length) fail("BAD_ARGS", "--certs must include the certificate of every party (same serial and hash as in the deal)", flags);
        const file = save(b, `${deal.id}.bundle.json`);
        return out({ ok: true, file, deal_sha256: b.deal_sha256 }, () => `Wrote ${file} (deal, ${b.records.length} records, ${b.certificates.length} certificates)`, flags);
      }
      case "verify": {
        const doc = readJson<Record<string, unknown>>(pos[1], "<deal.json|bundle.json>");
        const isBundle = doc.type === "stet-deal-bundle";
        const deal = (isBundle ? doc.deal : doc) as import("./deal").Deal;
        const certs = [...((isBundle ? doc.certificates : []) as AgentCert[]), ...certFiles()];
        const recs = [...((isBundle ? doc.records : []) as import("./deal").DealCancel[]), ...records(pos.slice(2))];
        // Each certificate as it stood on the deal date. Self-declared ones are not in a registry.
        let certChecks: Record<string, CertCheck> | undefined;
        if (flags.online === true && Array.isArray(deal?.parties)) {
          certChecks = {};
          for (const p of deal.parties) {
            const cert = certs.find((c) => c.serial === p.cert);
            if (!cert) continue;
            if (cert.level === "self_declared") {
              certChecks[p.cert] = { valid: false, status: "self_declared", label: null, reasons: ["self_declared"], details: [], warnings: [] };
              continue;
            }
            const rep = await verifyTarget(p.cert, { registry: str(flags, "registry"), on: p.ts.slice(0, 10) });
            if (rep.results[0]) certChecks[p.cert] = rep.results[0];
          }
        }
        const v = D.verifyDeal(deal, { certs, certChecks, records: recs });
        out(v, () => [`${v.status === "valid" || v.status === "cancelled" ? "✓" : "✗"} ${v.status} · deal ${v.deal_sha256.slice(0, 16)}…`, ...v.parties.map((p) => `  ${p.role}: ${p.agent} (${p.level ?? "?"}${p.operator ? `, ${p.operator}` : ""})`), ...v.details.map((d) => `  ${d}`), ...v.warnings.map((w) => `  ! ${w}`)].join("\n"), flags);
        process.exitCode = v.status === "valid" || v.status === "cancelled" ? 0 : 1;
        return;
      }
      default:
        return fail("BAD_ARGS", "deal commands: offer, accept, cancel, accept-cancel, verify, bundle. Run stet help.", flags);
    }
  } catch (e) {
    if ((e as { code?: string }).code) throw e;
    return fail("BAD_ARGS", (e as Error).message, flags);
  }
}

async function agentCommand(root: string, pos: string[], flags: Flags) {
  const sub = pos[0];
  switch (sub) {
    case "init": {
      const need = (k: string) => str(flags, k) ?? fail("BAD_ARGS", `--${k} is required`, flags);
      const warnings: string[] = [];
      const req = buildRequest(root, {
        warnings,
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
      return out({ ok: true, request: path, agent: req.agent.id, mandate_sha256: req.mandate.sha256, build_material_sha256: req.agent.build?.material_sha256, evidence: req.evidence ?? [], warnings }, () => `Wrote ${path}\n  agent ${req.agent.id}, mandate ${req.mandate.sha256.slice(0, 12)}…${req.agent.build ? `, build ${req.agent.build.material_sha256.slice(0, 12)}…` : "\n  no build fingerprint: run stet agent build, then agent init again, so the certificate notices when the agent changes"}${req.evidence ? `\n  evidence: ${req.evidence.map((e) => `${e.kind} by ${e.issuer}`).join(", ")} (send the files in .stet/agent/evidence/ with the request)` : ""}${warnings.map((w) => `\n  warning: ${w}`).join("")}\n  Send it to Stet to get Verified, or run: stet agent self-declare`, flags);
    }
    case "build": {
      const input = loadBuildInput(root) ?? fail("NOT_FOUND", "no agent.build in .stet/config.yml (model, prompts, tools, mcp, code): see AGENT-CERT.md, Build fingerprint", flags);
      try {
        const m = buildManifest(root, input!, mandateHash(root, str(flags, "mandate") ? resolve(str(flags, "mandate")!) : undefined));
        const path = writeManifest(root, m, str(flags, "out") ? resolve(str(flags, "out")!) : undefined);
        const warn = m.code.dirty ? ["the git working tree has uncommitted changes: the commit hash does not cover them"] : [];
        return out({ ok: true, build: path, sha256: m.sha256, material_sha256: m.material_sha256, prompts_sha256: m.prompts_sha256, warnings: warn }, () => [`Wrote ${path}`, `  build    ${m.sha256}`, `  material ${m.material_sha256} (model ${m.model.id}, ${m.tools.length} tools, ${m.mcp.length} MCP servers, mandate${m.prompts_material ? ", prompts" : ""})`, `  prompts  ${m.prompts_sha256} (${m.prompts.length} files)`, ...warn.map((w) => `  warning: ${w}`)].join("\n"), flags);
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
      return out({ certificate: certFile, level, verdict, changes: list, fields_known: !!changes, next, ...(enforce ? { enforce, blocked: stop } : {}) }, () => [`${certFile} (${level}): ${verdict === "none" ? "same build" : `${verdict} change`}`, ...list.map((c) => `  ${c.class.padEnd(8)} ${c.field}${c.from !== undefined || c.to !== undefined ? `: ${c.from ?? "(none)"} -> ${c.to ?? "(removed)"}` : ""}`), ...(changes ? [] : list.length ? ["  (no archived manifest for the certified build: only the class is known)"] : []), `  next: ${next}`].join("\n"), flags);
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
        return out({ binding: binding.toString("hex"), report_data_64: rd, fields: T.BINDING_FIELD }, () => [`binding  ${binding.toString("hex")}`, `64-byte report data: ${rd}`, ...Object.entries(T.BINDING_FIELD).map(([k, v]) => `  ${k.padEnd(9)} ${v}`)].join("\n"), flags);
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
        return fail("BAD_ARGS", (e as Error).message, flags);
      }
      const { sig: _old, ...body } = req;
      const next = sealWith(priv, { ...body, attestation }) as AgentRequest;
      writeRequest(root, next);
      const verified = T.VERIFIED_PLATFORMS.includes(tee);
      return out({ ok: true, request: p, platform: tee, evidence_sha256: attestation!.evidence_sha256, binding: binding.toString("hex"), issuer_verifies: verified }, () => `Added ${tee} evidence to ${p} (${attestation!.evidence_sha256.slice(0, 16)}…)${verified ? "" : `\n  warning: Stet ${VERSION} does not verify ${tee} evidence: the issuer cannot certify it as attested yet`}\n  Send the request to the issuer; it checks the chain and the measurement before it sets hardware (attested).`, flags);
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
        return out({ provider, binding: binding.toString("hex") }, () => [`binding  ${binding.toString("hex")}`, `  Give these 32 bytes to ${provider} as the attestation nonce. With generic/1 the report data is`, "  sha256(canonical {type: stet-inference-report-data, v: 1, nonce, deployment_sha256, models sorted}) || 32 zero bytes (INFERENCE.md)."].join("\n"), flags);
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
          return fail("NETWORK", (e as Error).message, flags);
        }
      } else doc = readFileSync(ev!);
      let entry: import("./inference").InferenceAttestation;
      try {
        entry = I.makeInferenceAttestation(provider!, adapterId!, doc!, req.agent.receipt_key, manifest!, nonce);
      } catch (e) {
        return fail("BAD_ARGS", (e as Error).message, flags);
      }
      // One entry per provider: a new document for the same provider replaces the old one.
      const list = [...(req.inference_attestations ?? []).filter((x) => x.provider !== provider), entry!];
      if (list.length > I.MAX_INFERENCE) fail("BAD_ARGS", `too_many_inference: at most ${I.MAX_INFERENCE} providers per certificate`, flags);
      const { sig: _old, ...body } = req;
      const next = sealWith(priv, { ...body, inference_attestations: list, build_manifest: manifest! }) as AgentRequest;
      writeRequest(root, next);
      return out({ ok: true, request: p, provider, adapter: adapterId, evidence_sha256: entry!.evidence_sha256, binding: binding.toString("hex"), entries: list.length }, () => `Added ${provider} inference evidence (${adapterId}) to ${p} (${entry!.evidence_sha256.slice(0, 16)}…)\n  Send the request to the issuer; it checks the chain, the deployment and the model before it sets inference (needs verifiers 0.15 or later).`, flags);
    }
    case "wba": {
      // Web Bot Auth: the JWKS to publish and the keyid to put in the certificate (stet agent init --wba-key).
      const pub = str(flags, "pub") ?? fail("BAD_ARGS", "--pub <public.pem> is required (the key the agent signs HTTP requests with)", flags);
      if (!existsSync(pub!)) fail("NOT_FOUND", `no such key file: ${pub}`, flags);
      const dir = wbaDirectory([readFileSync(pub!, "utf8")]);
      const domain = str(flags, "domain");
      return out({ keyid: dir.keys[0]!.kid, directory: dir, serve_at: domain ? wbaDirectoryUrl(domain) : `https://<domain>/${WBA_DIRECTORY_PATH}`, content_type: "application/http-message-signatures-directory+json" }, () => `keyid ${dir.keys[0]!.kid}\nServe this at ${domain ? wbaDirectoryUrl(domain) : `https://<domain>/${WBA_DIRECTORY_PATH}`} (content-type application/http-message-signatures-directory+json):\n${JSON.stringify(dir, null, 2)}`, flags);
    }
    case "self-declare": {
      const p = requestPath(root);
      if (!existsSync(p)) fail("NOT_FOUND", "no .stet/agent/request.json: run stet agent init first", flags);
      const hide = (str(flags, "hide") ?? "").split(",").map((x) => x.trim()).filter(Boolean);
      const cert = selfDeclare(root, JSON.parse(readFileSync(p, "utf8")) as AgentRequest, { days: num(flags, "days"), hide, onDisclosures: (d) => saveDisclosures(root, d) });
      const path = join(stetDir(root), "agent", "self-declared.json");
      writeFileSync(path, JSON.stringify(cert, null, 2) + "\n");
      return out({ ok: true, certificate: path, serial: cert.serial, expires: cert.expires, label: LEVEL_LABEL.self_declared }, () => `Wrote ${path} (${LEVEL_LABEL.self_declared}), expires ${cert.expires}`, flags);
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
        return fail("BAD_ARGS", (e as Error).message, flags);
      }
      const file = resolve(str(flags, "out") ?? join(stetDir(root), "agent", "presentation.json"));
      writeFileSync(file, JSON.stringify(pres, null, 2) + "\n");
      return out({ ok: true, file, revealed: reveal }, () => `Wrote ${file}: the certificate with ${reveal.length ? reveal.join(", ") : "no hidden field"} revealed. Others check it with: stet agent verify ${file}`, flags);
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
      });
      if (flags.strict === true) applyStrict(report);
      out(report, () => report.results.map((r) => verifyText(r, sub === "show")).join("\n\n"), flags);
      process.exitCode = report.valid ? 0 : 1;
      return;
    }
    default:
      fail("BAD_ARGS", "agent commands: init, self-declare, verify, show. Run stet help.", flags);
  }
}

async function issuerCommand(pos: string[], flags: Flags) {
  const sub = pos[0];
  const need = (k: string) => str(flags, k) ?? fail("BAD_ARGS", `--${k} is required`, flags);
  const state = () => resolve(need("state"));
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
      return out({ ok: true, role, ...k }, () => `Wrote ${k.public} and ${k.private} (mode 600)\n  key sha256 ${k.sha256}\n  Move the private key into your password manager now, then delete the file.`, flags);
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
      return out({ ok: true, key_id: doc.key_id, role: doc.role, not_before: doc.not_before, not_after: doc.not_after }, () => `Delegated ${doc.key_id} (${doc.role}) ${doc.not_before} to ${doc.not_after}`, flags);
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
      return out(outFile ? { ok: true, out: outFile, nonce: n.nonce, issued: n.issued, key_id: n.key_id } : n, () => (outFile ? `Wrote ${outFile} (nonce ${n.nonce.slice(0, 16)}…, ${n.issued}). Send it to the operator: stet agent attest --binding --nonce ${outFile}, then the report, then stet agent attest --tee … --nonce ${outFile}` : JSON.stringify(n, null, 2)), flags);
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
        checks: parseChecks(readFileSync(checksFile, "utf8")),
        priv: loadPrivateKey(need("key")),
        days: num(flags, "days"),
        registry: str(flags, "registry") ?? process.env.STET_REGISTRY,
        license: str(flags, "license"),
        ...attestTrust(flags),
        recordNonce: flags["record-nonce"] === true,
        hide: (str(flags, "hide") ?? "").split(",").map((x) => x.trim()).filter(Boolean),
        onDisclosures: (d) => {
          const f = resolve(str(flags, "disclosures-out") ?? fail("BAD_ARGS", "--hide needs --disclosures-out <file> (send that file to the operator, never publish it)", flags));
          writeFileSync(f, JSON.stringify(d, null, 2) + "\n", { mode: 0o600 });
        },
      });
      return out({ ok: true, serial: cert.serial, level: cert.level, agent: cert.agent.id, expires: cert.expires, ...(cert.hardware ? { hardware: cert.hardware } : {}), ...(cert.inference ? { inference: cert.inference } : {}) }, () => `Issued ${cert.serial} (${LEVEL_LABEL[cert.level]}${cert.hardware ? `, attested ${cert.hardware.platform}` : ""}${cert.inference ? inferenceIssueText(cert.inference) : ""}) for ${cert.agent.id}, expires ${cert.expires}\n  Next: stet issuer registry build --state <dir> --out <registry dir>`, flags);
    }
    case "renew": {
      const oldSerial = pos[1] ?? fail("BAD_ARGS", "missing <old-serial>", flags);
      const reqFile = pos[2];
      if (!reqFile || !existsSync(reqFile)) fail("NOT_FOUND", "missing or unknown <request.json>", flags);
      if (statSync(reqFile!).size > MAX_REQUEST_BYTES) fail("BAD_ARGS", `${reqFile} is larger than ${MAX_REQUEST_BYTES} bytes`, flags);
      const checksFile = need("checks");
      if (!existsSync(checksFile)) fail("NOT_FOUND", `no such file: ${checksFile}`, flags);
      const renewReq = JSON.parse(readFileSync(reqFile!, "utf8")) as AgentRequest;
      const { cert, change } = renewIntoState(state(), oldSerial!, renewReq, {
        evidence: await issueEvidence(renewReq, flags, str(flags, "level") ?? oldLevel(state(), oldSerial!), state()),
        reason: need("reason") as RenewReason,
        level: str(flags, "level") as "verified" | "audited" | undefined,
        checks: parseChecks(readFileSync(checksFile, "utf8")),
        priv: loadPrivateKey(need("key")),
        days: num(flags, "days"),
        registry: str(flags, "registry") ?? process.env.STET_REGISTRY,
        license: str(flags, "license"),
        ...attestTrust(flags),
        recordNonce: flags["record-nonce"] === true,
      });
      return out({ ok: true, serial: cert.serial, renews: oldSerial, change, level: cert.level, expires: cert.expires, ...(cert.inference ? { inference: cert.inference } : {}) }, () => `Renewed ${oldSerial} as ${cert.serial} (${change} build change, ${LEVEL_LABEL[cert.level]}${cert.hardware ? `, attested ${cert.hardware.platform}` : ""}${cert.inference ? inferenceIssueText(cert.inference) : ""}), expires ${cert.expires}\n  Next: stet issuer registry build --state <dir> --out <registry dir>`, flags);
    }
    case "revoke": {
      const serial = pos[1] ?? fail("BAD_ARGS", "missing <serial>", flags);
      const list = revokeCert(state(), loadPrivateKey(need("key")), serial, need("reason") as CertRevokeReason, undefined, parseNextUpdate(str(flags, "next-update")), { rebuildFromLog: flags["rebuild-from-log"] === true });
      return out({ ok: true, serial, revoked: list.entries.length }, () => `Revoked ${serial}. Rebuild and publish the registry now.`, flags);
    }
    case "refresh-status": {
      const list = refreshRevocations(state(), loadPrivateKey(need("key")), undefined, parseNextUpdate(str(flags, "next-update")));
      return out({ ok: true, updated: list.updated, next_update: list.next_update, revoked: list.entries.length }, () => `Signed the revocation list again: valid until ${list.next_update}. Rebuild and publish the registry now, and again before that time.`, flags);
    }
    case "tester": {
      // Accredited testers (AGENT-CERT.md): the root signs who may give evidence that counts for audited.
      const { addTester, removeTester } = await import("./issuer");
      const domain = pos[2] ?? fail("BAD_ARGS", "missing <domain>", flags);
      if (pos[1] === "add") {
        const kinds = (str(flags, "kinds") ?? fail("BAD_ARGS", "--kinds redteam[,guardrail,…] is required", flags))!.split(",").map((x) => x.trim()).filter(Boolean);
        const t = addTester(state(), await rootSigner(), { domain: domain!, kinds, notAfter: str(flags, "not-after") ?? addDays(today(), 365) });
        return out({ ok: true, domain: t.domain, kinds: t.kinds, not_after: t.not_after }, () => `Accredited ${t.domain} for ${t.kinds.join(", ")} until ${t.not_after}. Rebuild and publish the registry now.`, flags);
      }
      if (pos[1] === "remove") {
        removeTester(state(), await rootSigner(), domain!);
        return out({ ok: true, domain, removed: true }, () => `Removed ${domain} from the accredited testers. Rebuild and publish the registry now.`, flags);
      }
      return fail("BAD_ARGS", "issuer tester add|remove <domain> [--kinds redteam,…] [--not-after YYYY-MM-DD] --root-key - --state <dir>", flags);
    }
    case "revoke-key": {
      const keyId = pos[1] ?? fail("BAD_ARGS", "missing <key-id>", flags);
      const rev = revokeKey(state(), await rootSigner(), keyId, need("reason") as KeyRevocation["reason"]);
      return out({ ok: true, key_id: rev.key_id, revoked_on: rev.revoked_on }, () => `Revoked key ${rev.key_id}. Re-issue its active certificates with another key.`, flags);
    }
    case "registry": {
      if (pos[1] === "build") {
        const outDir = resolve(need("out"));
        const r = buildRegistry(state(), outDir, { url: str(flags, "url") });
        return out({ ok: true, out: outDir, ...r }, () => `Built the registry in ${outDir}: ${r.agents} certificates, ${r.files.length} files${r.warnings.map((w) => `\n  warning: ${w}`).join("")}`, flags);
      }
      if (pos[1] === "verify") {
        const src = pos[2] ?? fail("BAD_ARGS", "missing <dir|url>", flags);
        const roots = trustRoots();
        const r = await verifyRegistry(/^https?:\/\//.test(src) ? src : resolve(src), { roots: roots.roots, rootsSource: roots.source });
        out(r, () => [r.ok ? `✓ registry ok: ${r.agents.length} certificates` : `✗ ${r.problems.length} problems`, ...r.problems.map((p) => `  ${p}`), ...r.agents.map((a) => `  ${a.serial} ${a.status}`), ...r.warnings.map((w) => `  warning: ${w}`)].join("\n"), flags);
        process.exitCode = r.ok ? 0 : 1;
        return;
      }
      return fail("BAD_ARGS", "issuer registry build|verify", flags);
    }
    default:
      fail("BAD_ARGS", "issuer commands: keygen, delegate, issue, revoke, revoke-key, registry build, registry verify. Run stet help.", flags);
  }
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
    process.stderr.write(`stet: warning: --trust-local-keys: tester keys taken from local files, logged in ${join(state, "evidence-keys-overrides.log")}\n`);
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
      return JSON.parse(readFileSync(resolve(f!), "utf8")) as unknown;
    } catch {
      return fail("BAD_ARGS", `${f} is not JSON`, flags);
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
    return [`${c.status === "pass" ? "✓" : c.status === "unchecked" ? "?" : "✗"} ${c.status}: ${x.kind} by ${x.issuer}${c.self_issued ? " (self-issued by the operator, does not count for audited)" : ""}`, `  about ${x.subject?.agent} build ${String(x.subject?.build_sha256).slice(0, 12)}… · expires ${x.expires}${x.summary ? ` · ${x.summary.pass}/${x.summary.tests} pass, ${x.summary.fail} fail` : ""}`, ...c.problems.map((p) => `  ${p}`)].join("\n");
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
      return out({ ok: true, private: priv, public: pub, keys_file: keysFile, key_sha256: keyFingerprint(k.publicPem), serve_at: E.keysUrl(domain!) }, () => `Wrote ${priv} (mode 600, move it into your password manager), ${pub} and ${keysFile}\n  key sha256 ${keyFingerprint(k.publicPem)}\n  Serve ${keysFile} at ${E.keysUrl(domain!)}`, flags);
    }
    case "sign": {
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
      return out({ ok: true, file, sha256: h, expires: st.expires, warnings: summary ? [] : ["no --summary: tests, pass and fail are 0"] }, () => `Wrote ${file} (${st.kind} by ${st.issuer} about ${st.subject.agent}, expires ${st.expires})\n  sha256 ${h}${summary ? "" : "\n  warning: no --summary: tests, pass and fail are 0"}\n  Send it to the operator: stet evidence add ${basename(file)}`, flags);
    }
    case "verify": {
      const stmt = readStatement(pos[1]);
      const certFile = str(flags, "cert");
      const cert = certFile ? (JSON.parse(readFileSync(resolve(certFile), "utf8")) as AgentCert) : undefined;
      const s = stmt as { subject?: { agent?: string; build_sha256?: string } };
      const agentId = cert?.agent?.id ?? String(s?.subject?.agent ?? "");
      const operatorDomain = cert?.operator?.domain ?? "";
      const k = await keysFor(stmt, operatorDomain);
      const c0 = E.checkStatement(stmt, { agent: agentId, operatorDomain, receiptKey: cert?.agent?.receipt_key ?? "", build: cert?.agent.build, on: today(), ...k });
      // Without --cert there is nothing to compare the build or the operator with: only the signature was checked (review F-8).
      const c = !cert && c0.status === "pass" ? { ...c0, status: "signature_only" as const, problems: ["signature and key only: pass --cert <certificate.json> to compare the agent, the build and the operator"] } : c0;
      const listed = cert ? (cert.evidence ?? []).some((e) => e.sha256 === E.statementSha(stmt)) : undefined;
      out({ ...c, sha256: E.statementSha(stmt), ...(cert ? { listed_in_certificate: listed } : {}) }, () => show(c, stmt) + (cert && !listed ? "\n  note: the certificate does not list this statement" : ""), flags);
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
      return out({ ok: true, file, sha256: E.statementSha(stmt), status: c.status, self_issued: c.self_issued, warnings }, () => `Stored ${file}\n  Next: stet agent init … again, so the request lists it. Publish the file at ${E.statementUrl(domain, E.statementSha(stmt))} so others can check it${warnings.map((w) => `\n  warning: ${w}`).join("")}`, flags);
    }
    default:
      return fail("BAD_ARGS", "evidence commands: keygen, sign, verify, add. Run stet help.", flags);
  }
}

main();

const publicKeyPemOfFolder = (root: string) => readFileSync(join(stetDir(root), "keys", "public.pem"), "utf8");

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
  for (const w of [...inferenceMinTcbWarnings(policy, f!), ...inferenceHostDataWarnings(policy, f!)]) process.stderr.write(`${w}\n`);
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
  process.stderr.write(`stet: warning: --trust-extra-root: trusting vendor root ${sha256} from ${f} besides the pinned AMD roots. A certificate whose chain ends in it records extra_root_sha256 in the log, and verifiers do not show it as attested.\n`);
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
  if (warning) process.stderr.write(`${warning}\n`);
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
      return fail("BAD_KEYS", (e as Error).message, flags);
    }
    const pub = join(dir, "public.pem");
    if (!existsSync(pub)) return fail("NOT_FOUND", "this folder has no key yet: run stet init", flags);
    const pem = readFileSync(pub, "utf8");
    const hw = existsSync(H.hardwarePath(dir)) ? H.readHardwareKeyFile(dir) : undefined;
    const info = { alg: K.publicKeyAlg(pem), storage: hw ? hw.kind : "file", key_sha256: K.keyFingerprint(pem), public_key: pub };
    return out(info, () => `${info.alg} ${info.storage} key ${info.key_sha256}\n  ${pub}`, flags);
  };
  // Never commit the HMAC secret of a hardware folder or a key that was moved aside.
  const ignoreKeys = () => {
    const gi = join(stetDir(root), ".gitignore");
    let text = existsSync(gi) ? readFileSync(gi, "utf8") : "";
    for (const line of ["keys/private.pem", "keys/hmac.key", "keys/*.replaced-*"]) {
      if (!text.split("\n").includes(line)) text = `${text}${text && !text.endsWith("\n") ? "\n" : ""}${line}\n`;
    }
    mkdirSync(stetDir(root), { recursive: true });
    writeFileSync(gi, text);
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
      const k = alg === "p256" ? K.generateP256() : K.generateEd25519();
      mkdirSync(dir, { recursive: true });
      ignoreKeys();
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      for (const f of ["private.pem", "public.pem", "hardware.json"]) if (existsSync(join(dir, f))) renameSync(join(dir, f), join(dir, `${f}.replaced-${stamp}`));
      writeFileSync(join(dir, "private.pem"), k.privatePem, { mode: 0o600 });
      writeFileSync(join(dir, "public.pem"), k.publicPem);
      return show();
    }
    case "hardware": {
      const kind = str(flags, "kind") ?? fail("BAD_ARGS", `--kind ${H.HARDWARE_KINDS.join("|")} is required`, flags);
      ignoreKeys();
      try {
        H.createHardwareKey(dir, kind!, { hasReceipts, replace: flags.replace === true, requirePresence: flags["require-presence"] === true });
      } catch (e) {
        return fail(e instanceof H.HardwareUnavailable ? "UNSUPPORTED" : "BAD_ARGS", (e as Error).message, flags);
      }
      return show();
    }
    default:
      return fail("BAD_ARGS", "keys commands: show, new --alg ed25519|p256, hardware --kind secure-enclave|tpm|pkcs11", flags);
  }
}
