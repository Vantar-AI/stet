# Plan D: delegation chain (design, no code changed)

## 0. How I read the code, and the short answer

**Read method.** `/tmp/stet-delegation-design` did not exist. My session is read-only and may not create files, so I did not clone. I read every file through `gh api` at commit `2ce5a82` (release 0.23.0, #84). All `path:line` references are for that commit. I did not touch `/Users/malte/Development/stet`. I ran no tests and no code.

**The design in 10 lines.**
1. A delegation is one signed JSON object (`stet-delegation` v1), a "link". A chain is the root certificate plus 1 to 3 links.
2. The delegator signs with its own agent key: the certificate's `agent.receipt_key` for link 1, the previous link's `delegate.key` after that.
3. Each link binds to the root certificate hash, the parent link hash, the sub-agent's public key, a time window (maximum 24 h), a remaining depth and an audience (the key of the enforcement point).
4. Version 1 has one mode only: every delegated call goes through the root agent's own enforcement point (its gateway, or its folder). One log, one budget, one STOP file.
5. Authority is enforced two times. At run time, the call must pass `decide()` for the root mandate and for every link (intersection). Statically, `grantSubset()` proves child ⊆ parent for every link. The default is refuse.
6. The sub-agent proves possession of its key on every call with a signed request, like `stet-on-behalf-request`.
7. Daily limits cannot multiply: `spentToday` already sums the whole folder (`src/act.ts:205-213`), and each link adds its own narrower sum.
8. "On behalf of" stays. It is the opposite direction. Delegation reuses its request format, nonce store and `decide()`, but not its receipt fields.
9. Opt-in at three places: a new mandate field `delegation`, a gateway flag, a config key. Without them, every delegation is refused.
10. Minimum verifier: 0.24. Older verifiers fail closed on a chain file only if the file does not use the member name `certificate` (see finding W8).

---

## 1. Prior art

### Macaroons
Macaroons (Birgisson and others, Google, NDSS 2014) are bearer tokens with a chained HMAC. Any holder can add a caveat. Caveats only restrict. The service checks all caveats at request time. Third-party caveats need a discharge macaroon.

Copy: authority is the conjunction of all caveats, checked at the request. That is the run-time intersection in this plan. Copy the time caveat. Avoid: the bearer model (no proof of possession), the symmetric key (only the issuing service can verify, so no offline third party), and free-form caveat text (a verifier that does not understand a caveat must refuse it).

### Biscuit
Biscuit is a public-key token. It has an authority block and appended blocks, each signed in a key chain, so a holder can attenuate offline and anyone with the root public key can verify. Its policy language is a Datalog dialect with checks in each block. Details of the newer versions (third-party blocks, sealing) are to verify.

Copy: chained public-key blocks, offline verification from one root key, "every block's checks must pass". Avoid: a general logic language. Subset between two Datalog policies is not decidable in a simple way, it needs a new dependency (`AGENTS.md:21` says ask first), and it is a large attack surface.

### UCAN
UCAN tokens name an issuer and an audience by key (DIDs), carry capabilities, and point to parent tokens as proofs. Each delegation is signed by its issuer. The verifier must check that each capability is covered by a proof and that the time window lies inside the proof's window. The exact field names of the 1.0 split into delegation, invocation and revocation specs are to verify.

Copy: issuer-to-audience key chain, parent referenced by hash, the verifier checks attenuation, the leaf key signs each invocation, time windows nest, any issuer in the chain may revoke by hash. Avoid: DID resolution over the network, capability semantics that each service defines for itself (then subset lives outside the token), long-lived tokens.

### SPIFFE / WIMSE and OAuth token exchange (RFC 8693)
SPIFFE gives a workload a short-lived identity document (SVID, X.509 or JWT) from a trust domain. It is identity, not authorization, and has no attenuation. WIMSE is an IETF working group on workload identity across several systems; the state of its drafts is to verify. RFC 8693 lets a client exchange a `subject_token` (and an optional `actor_token`) at an authorization server. The new token can carry `act` (the current actor), nested `act` claims (earlier actors), and `may_act` (who may act). The RFC says nested actors are for information, not for access decisions (I am fairly sure; to verify the exact sentence).

Copy: the actor chain is written into the artefact (here: the receipt), audience restriction, a `may_act`-style opt-in at the parent (here: the mandate field `delegation`), and the clear split between delegation and impersonation (the receipt names the sub-agent, never the parent). Avoid: an online server at each hop (not offline), narrowing that is server policy with no proof inside the token.

### "Delegation for AI agents" proposals
"Authenticated Delegation and Authorized AI Agents" (South and others, 2025, MIT-led) proposes agent credentials and delegation tokens on top of OAuth 2.0 and OpenID Connect, and a way to turn natural-language permissions into auditable access rules. I am fairly sure of this summary; details are to verify. A Google DeepMind paper named "Intelligent AI Delegation" (2026) exists as far as I know; its content is to verify, so I take nothing from it.

Copy from the first: the human principal stays visible in the chain (here: `mandate.signed_by` and `mandate.signature`). Avoid: natural-language scope in the token.

### AMEP invariant I1 and CSA IAM-AG-03
I know AMEP I1 only from this repository: "A certificate does not check that a delegated mandate is narrower than its parent. Other formats cover this (for example AMEP, invariant I1)" (`LIMITS.md:27`). The exact text of I1 is to verify. The wording of CSA IAM-AG-03 comes from the task text; check it against the draft before a public claim.

Copy: state narrowing as a named invariant, checked when the link is made and each time it is verified. Avoid: a claim of compliance before someone reads both texts.

---

## 2. The delegation object

### 2.1 Keys today
- **Receipt key** (folder key): the agent's own key. It signs receipts, certificate requests, deals and on-behalf requests (`src/onbehalf.ts:99-123`, `src/receipts.ts:165-170`). Ed25519 or P-256 (`src/keys.ts:192-195`). The certificate names it as `agent.receipt_key`.
- **Gateway key**: held outside the agent. It signs only `act` receipts with `checked_by: "gateway"` (`src/agentcert.ts:1139`).
- **Person key** (`.stet/people.yml`): signs the mandate (`src/mandatesig.ts:40-61`) and approvals (`src/approval.ts:108-135`). Ed25519 only.
- There is no "operator key". The operator is the legal entity; its people sign.

### 2.2 Who signs a link
**The delegator's agent key.** Link 1: the root certificate's `agent.receipt_key`. Link n: the `delegate.key` of link n-1.

Reasons:
- A verifier gets the key from the issuer-signed certificate, offline. No new trust anchor.
- Sub-agents start at machine speed. A person cannot sign each one. Person keys stay for the two human decisions: the mandate and an approval.
- The same key already signs a call for another agent (`src/onbehalf.ts:189-193`). This is the existing pattern.
- The person still decides whether delegation is allowed at all: the new mandate field `delegation` is covered by `mandate.signature` and by the issuer's signature over the summary.

Why not the gateway key: a link signed by the agent key and bound to the gateway as audience gives the same safety. The gateway checks every link on every call, so it need not sign it. See open decision 2.

### 2.3 The mandate opt-in (new, optional)
```json
"delegation": { "max_depth": 1, "max_ttl": "1h", "actions": ["search", "refund"] }
```
- `max_depth`: 1 to 3. Number of links allowed below this agent.
- `max_ttl`: `30s` to `24h`, the form of `parseTtl` (`src/approval.ts:64-70`).
- `actions`: optional. Only these may be delegated. Left out: all actions except `signed_only` ones.
- Absent field: this agent may not delegate (`delegation_not_allowed`).
- `stet agent init` copies it into `mandate.summary` (`src/agentcert.ts:308-315`), so the issuer signs it.

### 2.4 The link
```json
{
  "type": "stet-delegation",
  "v": 1,
  "id": "9f0c…32 hex",
  "root": { "serial": "sac_2026_000123", "cert_sha256": "<sha256 of the canonical certificate>", "mandate_sha256": "<certificate mandate.sha256>" },
  "depth": 1,
  "parent_sha256": "<only when depth > 1: sha256 of the canonical parent link, sig included>",
  "delegator": { "agent": "agent:acme.com/buyer", "key_sha256": "<fingerprint of the signing key>" },
  "delegate": { "agent": "agent:acme.com/buyer.sub-1", "key": "-----BEGIN PUBLIC KEY-----…" },
  "audience": { "executor_key_sha256": "<fingerprint of the root's enforcement key>" },
  "issued_at": "2026-12-23T10:00:00Z",
  "not_before": "2026-12-23T10:00:00Z",
  "not_after": "2026-12-23T11:00:00Z",
  "max_depth": 0,
  "grant": {
    "actions": ["refund"],
    "limits": [{ "action": "refund", "currency": "USD", "max_per_action": "50.00", "max_per_day": "100.00" }],
    "human_approval_over": "25.00 USD",
    "arg_rules": { "refund": { "order": { "max_length": 40 } } }
  },
  "sig": "<base64, 64 bytes>"
}
```
Bindings:
- **Parent certificate**: `root.cert_sha256` = `certSha(cert)` (`src/agentcert.ts:265`). A renewed certificate has another hash, so every old link dies at renewal.
- **Parent link**: `parent_sha256` = `sha(canonical(link))` with `sig` included. Same convention as `certSha` and `list_sha256` (`src/killswitch.ts:179`).
- **Sub-agent key**: `delegate.key`, SPKI PEM, Ed25519 or P-256, not of small order (`publicKeyAlg`, `src/keys.ts:70-76`). It must differ from the root's receipt key, the root's gateway key and every earlier delegate key (the rule of `gatewayKeyProblem`, `src/agentcert.ts:1000-1010`).
- **Sub-agent id**: `AGENT_ID_RE` (`src/agentcert.ts:57`), same domain as `operator.domain` of the root, not equal to any id higher in the chain.
- **Time**: ISO UTC with `Z` (the `ISO_RE` of `src/onbehalf.ts:92`). `not_after - not_before` ≤ min(24 h, `max_ttl`).
- **Depth**: `depth` is the position (1, 2, 3). `max_depth` is what the delegate may still hand on. It must be at most the parent's value minus 1. Hard code limit: 3 links.
- **Audience**: required. The fingerprint of the key that signs the root agent's enforced receipts: `agent.gateway_key` when the certificate names one, else `agent.receipt_key`. A gateway accepts a link only when this equals its own `executorKey()` (`src/gateway.ts:332-334`).

`grant` may hold only `actions`, `limits`, `human_approval_over`, `arg_rules`. Everything else is inherited from the root and cannot be set by a link: `approvers`, `tool_map`, the `on_behalf` fields, `counterparties`. Unknown fields at any level are refused.

### 2.5 Canonical form and signature
Reuse, no new crypto code:
- `canonical()` (`src/keys.ts:10-20`) for the signing input and for hashes.
- `sealWith(priv, body)` to sign, `verifySealed(pub, link, { allowP256: true })` to check (`src/keys.ts:216-226`).
- `sha()` (`src/keys.ts:22`), `keyFingerprint()` (`src/keys.ts:174-176`), `samePublicKey()` (`src/keys.ts:179-185`).
- `parseStrictJson()` (`src/strict-json.ts:9-34`) to read a chain, so a key twice is refused.
- `parseArgRules()` (`src/argrules.ts:132-182`) to read and normalise `grant.arg_rules`.
- `folderPrivateKey(root)` (`src/receipts.ts:165-170`) for the signer, so hardware keys work.

The `type` member separates a link from every other signed object. A link put into a receipt log fails there (`prev`, `kind`); a receipt given as a link fails the shape check.

### 2.6 The chain file
```json
{ "v": 1, "type": "stet-delegation-chain", "root_certificate": { … }, "disclosures": [ … ], "links": [ { … } ] }
```
The member is `root_certificate`, not `certificate`. Reason: `unwrap()` takes any object with a `certificate` member and verifies that (`src/agentverify.ts:106-109`, `src/killswitch.ts:197-201`). An older `stet agent verify` given a chain with `certificate` would say `valid: true` for the parent and ignore the links. With `root_certificate` it reports `bad_format`. Limits: 3 links, 64 KiB per link, 256 KiB per file.

### 2.7 Proof of possession: the call request
```json
{ "type": "stet-delegation-request", "v": 1, "delegation_sha256": "<leaf link>", "agent": "agent:acme.com/buyer.sub-1",
  "action": "refund", "args_sha256": "…", "amount": "20.00", "currency": "USD",
  "executor_key_sha256": "…", "issued_at": "…", "nonce": "32 hex", "key_sha256": "…", "sig": "…" }
```
Same fields, limits and checks as `stet-on-behalf-request`: 5 minutes of life, 60 s skew, one nonce, bound to action, arguments, amount and executor (`src/onbehalf.ts:71-88`, `162-196`). Signed by `delegate.key` of the leaf link.

---

## 3. On behalf of versus delegation

**What "on behalf of" is today.** Two agents that each have their own Stet certificate. The caller holds the right. It runs one call for a requester. The mandate of the caller decides: `deny`, `own_mandate`, `both`, per action also `signed_only` (`src/onbehalf.ts:8-16`). In `both`, the requester's certificate mandate must also allow the call (`src/onbehalfcheck.ts:128-145`). The requester's certificate must be Stet issued, not self-declared, with no hidden fields (`src/killswitch.ts:252-258`). A signed request covers one call for 5 minutes (`src/onbehalf.ts:87`). No authority moves. It is a control against the confused deputy.

**What delegation is.** The holder of the right hands a part of it to a key with no certificate, for a time window, for many calls. The sub-agent acts in its own name.

**Relation.** They are opposite directions. Keep both.

| Part of on-behalf | Decision |
|---|---|
| Request format, checks, `REQUEST_MAX_AGE_MS`, `REQUEST_SKEW_MS` | Reuse: factor `requestProblems` into a shared helper for both request types |
| Nonce store `reserveRequest` / `releaseRequest` / `requestUsed` (`src/onbehalfcheck.ts:60-86`), `STET_NONCE_DIR` | Reuse, with a second folder `.stet/delegated/` |
| `summaryAsMandate` + `decide` to judge a foreign mandate (`src/act.ts:47-50`, `79-83`) | Reuse for each link's grant |
| Per-requester daily sum `spentTodayFor` (`src/act.ts:226-234`) | Copy the pattern for per-link sums |
| Receipt fields `on_behalf_of`, `on_behalf_request` | Do not reuse. Older verifiers would run the on-behalf rules on them (`src/act.ts:635`) and report `on_behalf_denied` |
| `certStatus` with `peer` | Not used. A sub-agent has no certificate |

Version 1 keeps the two apart: a delegated call that also names `stet/on_behalf_of` is denied. A delegate cannot be a requester in mode `both` (it has no certificate, so today's code already answers `requester_cert_invalid`).

---

## 4. The subset rule

### 4.1 Definition
Order decisions: `allow` < `ask` < `deny`. Child ⊆ parent means: for every call and every equal `spentToday`, the child's decision is at least as strict as the parent's. So child `allow` implies parent `allow`, and child `ask` implies the parent is not `deny`.

`grantSubset(child, parent)` returns `ok`, or `widened` with a path, or `undecidable` with a path. Both sides are first read by the same parsers (`parseArgRules`, `parseApproval`, `compareDecimal`). Anything not in the table below is `undecidable`. `undecidable` and `widened` both refuse.

For link 1 the parent is the root's `mandate.summary`. For link n it is the grant of link n-1.

### 4.2 Every construct of `stet-mandate` v1 (`schema/mandate.v1.schema.json:10-99`)

| Construct | Check that child ⊆ parent | Refused |
|---|---|---|
| `actions` | Each child action is in the parent list (exact string). Not empty, no entry twice, each matches `[^\s]{1,128}` (`src/onbehalf.ts:25`). With `delegation.actions` in the root mandate: also in that list | An action the parent lacks |
| `limits[]`, entry present | If the parent has a limit for the action, the child must have one too | Child has none (no limit means no ceiling, `src/act.ts:92-93`) |
| `limits[].currency` | Equal to the parent's | Another currency |
| `limits[].max_per_action` | If the parent has it: the child has it and `compareDecimal(child, parent) <= 0` (`src/deal.ts:86-94`) | Missing or higher in the child |
| `limits[].max_per_day` | Same rule | Missing or higher in the child |
| `limits` form | At most one entry per action; amounts match `^\d+(\.\d{1,8})?$` | Two entries for one action; 9 or more decimals |
| `human_approval_over` | If the parent has it: the child has it, same currency, amount ≤ parent's (both read by `parseApproval`, `src/act.ts:69-72`) | Missing, higher, or another currency |
| `arg_rules`, action level | Parent has no rules for the action: the child may have any valid rules. Parent has rules: the child must have rules | Parent has rules, child has none |
| `arg_rules`, argument names | Every child argument name is in the parent's rules. Every parent argument that is not `optional` is in the child, also not `optional` | A new argument name in the child; a required parent argument left out (the child would allow a call the parent fails as "missing", `src/argrules.ts:269-273`) |
| `optional` | Child `optional` only when the parent is `optional` | Child optional, parent required |
| `on_fail` | Child `deny` always. Child `ask` only when the parent is `ask` | Child `ask` under parent `deny` |
| `any: true` | Parent `any`: the child may be anything. Child `any` only when the parent is `any` | Child `any` under a parent with a real rule |
| `max_length` | Parent has it: the child has `max_length` ≤ parent's, or the literal rule below holds | Missing or higher |
| `one_of` | Parent has it: the child has `one_of` and every value is in the parent's list (exact string, as `src/argrules.ts:237`) | Child without `one_of`; a value the parent lacks |
| `email_domain` | Parent has it: the child has it and every entry is covered. `d` is covered by `d`, or by `*.x` when `d` ends with `.x`. `*.d` is covered only by `*.x` with `d == x` or `d` ends with `.x`. Entries are compared after `normDomainEntry` (`src/argrules.ts:103-109`); the match is the one of `domainMatches` (`src/argrules.ts:111`) | `*.d` under an exact `d`; `d` under `*.d` (a wildcard is subdomains only); any uncovered entry |
| `url_host` | Parent has it: the child has it and every entry is covered: the port text is equal (none equals none), and the host is covered as for domains. IP literals: the normalised entry is equal (`src/argrules.ts:114-129`, `222`) | Another port; an IP not listed; an uncovered host |
| Literal rule (any parent kind) | A child with `one_of` passes when every literal passes the parent's whole rule, tested with the parent's own check (`valueProblem`, `src/argrules.ts:234-247`) | A literal that fails |
| Two kinds that do not match | Not decided | For example child `email_domain` under parent `one_of`: `undecidable` |
| A rule kind the code does not know | Not decided | `undecidable`. There is no regex rule today (`KINDS`, `src/argrules.ts:24`); if one is added, regex against regex stays refused |
| `expires` | Not a grant field. The link's window must end on or before the root certificate's `expires` day and inside the parent link's window | A later end |
| `on_behalf`, `on_behalf_actions`, `on_behalf_requires_signature` | Not grant fields. A delegate never acts for another agent in version 1 | Any such field in a grant |
| Parent action marked `signed_only` | Cannot be delegated | `delegation_not_allowed` |
| `approvers` | Not a grant field. Approvals are checked against the root mandate's list (`src/act.ts:312-322`) | Any `approvers` in a grant |
| `tool_map` | Not a grant field. The enforcement point's map applies to all (`src/gateway.ts:280`) | Any `tool_map` in a grant |
| `counterparties` | Free text, never enforced (W4). Not a grant field | Any `counterparties` in a grant |
| `agent`, `signed_by`, `v`, `type` | Not grant fields | |

### 4.3 Strict subset or ⊆
Recommendation: **⊆ on the mandate fields, and always strict on depth and time.** Reasons:
- The safety property is "no link widens". A strict rule adds no safety.
- A strict rule blocks real cases: a parent with one action could never delegate it.
- A delegate is always strictly weaker in fact: it cannot delegate as deep, cannot approve, cannot act for others, cannot change the tool map, and its window is at most 24 h.
- The verify result carries `narrowed: true|false` per link, so an auditor who reads IAM-AG-03 literally can filter. This is open decision 1.

---

## 5. Shared budgets

### 5.1 Rule (version 1)
Every delegated call runs at the root agent's enforcement point and is written to its log. The audience binding forces this. Then:
- **Root limit.** `spentToday(root, action, currency)` sums every `act` receipt of the folder for that action and currency. It has no agent filter (`src/act.ts:205-213`). So the sub-agents' spend already counts against the root's `max_per_day`.
- **Link limit.** New `spentTodayUnder(root, linkSha, action, currency)`: the sum of today's receipts whose `delegation.chain` holds that link hash. Same form as `spentTodayFor` (`src/act.ts:226-234`). Each link's `max_per_day` is checked against the spend of its whole subtree.
- **Per call.** `max_per_action` and `human_approval_over` of the root and of every link.

Example: parent 100/day gives 100/day to three children. Each child is held to 100, and all four together to 100. The total is 100, not 300 or 400.

Atomicity is as today. In the gateway, calls with an amount run one at a time (`src/gateway.ts:363-364`). In `stet act check` the sum is not atomic (`LIMITS.md:24`).

### 5.2 Sub-agents on another gateway or another log
Version 1 refuses them: a link whose audience is not the root's enforcement key gives `delegation_audience`. Reason: two logs cannot share a sum offline.

The honest limits that stay:
- One root agent that runs replicas with separate folders already multiplies its own daily limit today. `spentToday` reads one folder, and there is no shared store for spend as there is for nonces (`STET_NONCE_DIR`, `src/onbehalfcheck.ts:51-54`). `GATEWAY.md:129` says "one gateway process per folder", but `LIMITS.md` does not list the effect on limits (W6). Delegation does not make this worse, and does not repair it.
- An upstream that moves money and then answers with an error is not counted (`GATEWAY.md:132`).

### 5.3 Later (not version 1): carve-out
A link for another enforcement point carries a fixed `budget` (action, currency, `max_total`). The root's gateway signs it and counts the full amount as spent on each day of the window. The child's gateway enforces `max_total` on its own log. The sum then holds offline, at the cost of unused budget. This needs the gateway as co-signer, so it is a separate design.

---

## 6. Verification algorithm

One pure function `verifyChain(chain, ctx)` in a new `src/delegation.ts` (no file or network access). All four callers use it. Every step fails closed. A step that cannot run is a failure, except where the table says warning.

| # | Step | Failure code |
|---|---|---|
| 0 | Size ≤ 256 KiB; `parseStrictJson`; known fields only at every level; 1 to 3 links; each link ≤ 64 KiB | `delegation_bad_format`, `delegation_too_long` |
| 1 | Root certificate: `verifyCert` with issuer document, revocation list and log (`src/agentcert.ts:1258`) | `delegation_root_invalid` plus the root's own reasons |
| 2 | Root status and staleness: at an enforcement point, `certStatus` (`src/killswitch.ts:212`), with `status_unchecked`, `status_stale`, `status_rollback` as today | `delegation_root_invalid` |
| 3 | Hidden fields: the root certificate has `_sd` and not every field is disclosed | `delegation_parent_hidden` |
| 4 | Opt-in: `mandate.summary.delegation` exists | `delegation_not_allowed` |
| 5 | Per link, binding: `root.serial`, `root.cert_sha256`, `root.mandate_sha256` equal the certificate's values | `delegation_root_mismatch` |
| 6 | Per link, chain: `depth` equals the position; `parent_sha256` equals the hash of the link before it (absent for link 1); `delegator` equals the certificate's agent and receipt key (link 1) or the previous `delegate` | `delegation_broken_chain` |
| 7 | Per link, signature: `verifySealed(delegatorKey, link, { allowP256: true })` | `delegation_bad_signature` |
| 8 | Per link, delegate: valid key; key and id not used higher in the chain; not the root's receipt or gateway key (this also makes a cycle impossible) | `delegation_key_reuse` |
| 9 | Per link, operator: the delegate id's domain equals `operator.domain` | `delegation_cross_operator` |
| 10 | Per link, audience: equals the fingerprint of `agent.gateway_key`, else of `agent.receipt_key`; at a gateway also equals its own key | `delegation_audience` |
| 11 | Per link, window: `not_before < not_after`; length ≤ min(24 h, `max_ttl`); inside the parent link's window; inside the certificate's `not_before` to `expires` | `delegation_window` |
| 12 | Per link, clock: now ≥ `not_before` minus 60 s; now ≤ `not_after` (no grace) | `delegation_not_yet_valid`, `delegation_expired` |
| 13 | Per link, depth: `max_depth` ≥ 0 and ≤ the parent's value minus 1 | `delegation_depth` |
| 14 | Per link, subset: `grantSubset(link.grant, parentGrant)` | `delegation_widened`, `delegation_undecidable` (both with the path) |
| 15 | Per link, revocation: a `delegation_revoke` receipt for this link or any link above it | `delegation_revoked` |
| 16 | Revocation state not readable (enforcement point: the log cannot be read) | `delegation_status_unknown` |

For one call, after the chain holds:

| # | Step | Failure code |
|---|---|---|
| 17 | The link was logged: a `delegation_create` receipt for each link exists in the log. If not, write it now, before the call | (write error: deny `delegation_status_unknown`) |
| 18 | Call request: shape, `delegation_sha256` is the leaf, action, argument hash, amount, executor key, time, signature by the leaf `delegate.key` | `delegation_unsigned` |
| 19 | Nonce not used and reserved when the call will run | `delegation_replayed` |
| 20 | `decide()` on the root mandate with the folder's `spentToday` | existing `mandate_deny` |
| 21 | `decide()` on each link's grant with `spentTodayUnder` for that link | `delegation_denied` |
| 22 | The strictest decision wins. `ask` needs an approval by a root approver, for `agent` = the delegate id | existing `approval_required` |

Who does what:
- **`stet agent verify <chain.json>`**: steps 0 to 16, with `--issuer`, `--revoked`, `--log` for offline use as today (`src/agentverify.ts:27-29`). A third party cannot see local revocations: step 15 becomes the warning `delegation revocation not checked`, and `--strict` turns it into a failure (the pattern of `applyStrict`, `src/agentverify.ts:366-377`). `valid` is true only when the root is valid and every link holds. Output adds `delegation: { links: [{ sha256, delegate, not_after, narrowed }], effective: <leaf grant> }`. Exit 0 or 1.
- **`stet act check --delegation <chain> --delegation-request <req>`**: kill switch first (`src/cli.ts:1325-1338`), then steps 0 to 22. Exit 0, 4 or 3 as today (`src/cli.ts:1421`).
- **`stet gateway`**: in `call()` after the kill switch and the mapping (`src/gateway.ts:373-400`). The chain and the request come in `params._meta["stet/delegation"]` and `["stet/delegation_request"]`, next to the on-behalf keys (`src/gateway.ts:91-92`). The time of the check is `started_at`. Two new reason codes in `GatewayReason` (`src/gateway.ts:88`): `delegation_invalid` (steps 0 to 19, with the list of codes) and `delegation_denied` (step 21). The gateway must know its own certificate hash: `certStatus` returns the certificate only for a peer today (`src/killswitch.ts:194`, `288`), so it needs a small extension.
- **Receipt check after the fact** (`stet agent verify --receipts`, in `actProblemsAll`, `src/act.ts:569`): for each `act` receipt with `delegation`, find the link objects in earlier `delegation_create` receipts of the same log, run steps 5 to 15 at the receipt's `started_at`, check the request (step 18) with the key in the link, the nonce (step 19) over the log, and steps 20 and 21 with running sums per link (the pattern of `src/act.ts:546-549`). New problems: `delegation_unknown`, `delegation_invalid`, `delegation_revoked`, `delegation_unsigned`, `delegation_denied`. Receipts keep hashes only, so a link's argument rules cannot be checked again: warning `delegation_args_unchecked`, as `requester_args_unchecked` today (`src/act.ts:534-540`).
- **`--act`** (`src/actcheck.ts`): three more checks. `authorization`: `delegation_logged_before_act` (the create receipt's `ts` ≤ t) and `call_signed_by_delegate`. `applicability`: `delegation_valid_at_act` (window, and no revoke receipt before t).

---

## 7. Receipts

### 7.1 What a sub-agent's `act` receipt carries
```json
"agent": "agent:acme.com/buyer.sub-1",
"mandate_sha256": "<the root mandate hash>",
"delegation": { "leaf": "<sha256 of the leaf link>", "chain": ["<sha256 link 1>", "<sha256 link 2>"], "root_serial": "sac_2026_000123" },
"delegation_request": { …the signed call request… }
```
`agent` is the delegate: the receipt says who acted. `mandate_sha256` stays the root's, so `mandate_matches_receipt` still holds (`src/actcheck.ts:184-186`).

### 7.2 Create and revoke
New receipt kind `delegate`, signed by the key that signs the `act` receipts at that enforcement point:
```json
{ "kind": "delegate", "tool": "delegation_create", "agent": "<delegator id>", "facts": [], "delegation": { "sha256": "…", "link": { …the whole link… } } }
{ "kind": "delegate", "tool": "delegation_revoke", "agent": "<who revoked>", "facts": [], "delegation": { "sha256": "…", "reason": "…" } }
```
The whole link is in the create receipt, as approvals and on-behalf requests are kept whole today (`src/receipts.ts:51`, `56`). An auditor can rebuild every chain from the log alone: the `act` receipt names the hashes, the create receipts hold the objects, the certificate is public. A link cannot be used before its create receipt is in the log ("each delegation step is logged").

### 7.3 How older verifiers treat this (checked in the code)
- Unknown receipt members: ignored by code. `verifyLines` checks the signature and the chain over the whole object and has no field list (`src/receipts.ts:597-629`). RECEIPTS.md states the same for `status` (`RECEIPTS.md:329`).
- Unknown receipt kinds: skipped by `actProblemsAll` (`src/act.ts:588`) and `checkReceipts` (`src/agentcert.ts:1142`).
- But a receipt of a kind other than `act` signed by the gateway key is `bad_signature` (`src/agentcert.ts:1139`). So with a gateway, an older `stet agent verify --receipts` reports `bad_receipts` for a log with delegation receipts. That is fail closed.
- An older `stet report --audit` reports `bad_kind` (`src/audit.ts:14`, `322`) and `agent_mismatch` for delegated `act` receipts (`src/audit.ts:323`).
- The receipt JSON schema before 0.24 refuses both the new kind and the new members (`schema/receipt.v1.schema.json:18`, `31-38`).
- A delegated `act` receipt signed by the folder key (no gateway) is accepted by an older `stet agent verify --receipts` as a normal call of the root. That is true as far as it goes (the call is inside the root mandate and the root's limits), but the link checks are not done.

**Minimum verifier: 0.24.** State in RECEIPTS.md: verifiers before 0.24 check signature, chain and the root mandate for these lines, not the delegation rules; with a gateway they report `bad_signature` on `delegate` lines. An operator turns delegation on only when its verifiers run 0.24. This is the same position as for the status key (`AGENT-CERT.md:111`).

The `audit-record` export refuses receipts that are not `act` (`src/auditrecord.ts:388`); the mapping document needs a row for delegated calls before export supports them.

---

## 8. Revocation and kill switch

| Event | How | Latency, stated honestly |
|---|---|---|
| The link ends | `not_after`, at most 24 h | Exact, by the enforcement point's clock. This is the main control |
| The parent revokes one link | `stet delegation revoke` writes a `delegation_revoke` receipt in the enforcement folder. Every call reads the log (cached parse, `src/receipts.ts:471-477`) | The next call that starts after the line is written. A call that is already running finishes. The subtree dies with it |
| Root certificate revoked | The existing status check on every call (`src/gateway.ts:376-378`) | Registry publish time plus up to `--status-max-age` (default 300 s). With a replayed old registry snapshot: until that list's `next_update` plus 5 minutes, 24 h by default (`RECEIPTS.md:308-309`) |
| Root certificate renewed or expired | The hash in `root.cert_sha256` no longer matches; expiry by date | At the first call after the gateway runs the new certificate |
| Operator stop | STOP file or `STET_STOP` at the enforcement point (`src/killswitch.ts:40-50`) | Immediate for the parent and every sub-agent, because all calls pass that point |

Limits:
- A third party that is not the enforcement point cannot see a single link's revocation. For it, only `not_after` and the root certificate's status act. Keep windows short.
- Someone who can write `.stet/` can cut the log or delete the STOP file. Same limit as today (`RECEIPTS.md:310`).
- For the audit view, a revocation for a leaked key makes earlier actions `unknown`, not `pass`, as for certificates (`src/actcheck.ts:167-171`).

---

## 9. Threat model

| Threat | What stops it | What remains |
|---|---|---|
| Confused deputy, wrong gateway | Audience binding; the root must be the gateway's own certificate (hash); the call request names the executor key | None known |
| Confused deputy, sub-agent asks the parent to act | That is on-behalf. The parent's `on_behalf` setting decides. A delegate has no certificate, so mode `both` denies | Mode `own_mandate` trusts the parent, as today |
| A sub-agent leaves the chain out and calls as the parent | New gateway flag `--signed-calls-only`: every call needs a signed request, the parent's signed by the receipt key | Without the flag the narrowing binds only honest sub-agents. The gateway does not authenticate clients today (W13) |
| Widening through a mishandled rule | Run-time intersection: the root mandate and every link must allow the call, with the arguments in hand. The static check is table-driven with default refuse, uses the same parsers on both sides, and has property and mutation tests | An offline verifier relies on the static check only |
| Replay of an expired link | Window checked on every call, no grace after `not_after` | Clock of the enforcement point |
| Replay of a revoked link | Revoke receipts in the log, checked per call | Third parties: see section 8 |
| Replay of a call request | Nonce, 5 minutes, executor binding, shared nonce folder for replicas | Replicas without a shared store, as today (`RECEIPTS.md:285`) |
| Cross-operator delegation | Delegate id must be in `operator.domain` | A delegate key can be given to anyone; the operator stays accountable |
| Sub-agent key stolen | Grant only, audience only, at most 24 h, shared budget, revoke | Spend up to the link's limits until revoked |
| Parent receipt key stolen | It can make links inside the root mandate, at most `max_depth` deep, 24 h each, again and again until the certificate is revoked for `key_compromise`. Links work only at the audience, so the gateway's checks, the shared budget and the STOP file still hold | Without a gateway the receipt key already signs everything (`LIMITS.md:23`, `40`). Back-dated links: the create receipt's time is the evidence, and it is gateway time only with a gateway |
| Depth or size denial of service | 3 links, 64 KiB per link, 256 KiB per chain, lists ≤ 1000 (`src/argrules.ts:26`); shape before signature, signature before subset | Each call costs 4 signature checks |
| Nonce folder growth | Delete nonce files older than 6 minutes (a request is stale by then) | The on-behalf folder has the same growth today (W11) |
| Cycles | Depth counts down; a key or id may appear once | None |
| Canonical form and duplicate keys | `parseStrictJson`; hashes over `canonical()`, never over raw bytes; refuse the member name `__proto__`; amounts ≤ 8 decimals | Another implementation must sort keys by UTF-16 code unit (`RECEIPTS.md:342`); the code comment says "code point" (W12) |
| Time of check and time of use | The decision time is `started_at`. Amount calls hold the write lock. A call may run up to 23 h (`src/gateway.ts:26`) and end after `not_after` | A revoke written while a call without an amount is being checked does not stop that call |
| Privacy: the sub-agent and each relying party see the parent's mandate | The grant shows only the delegated part. The root summary is public unless hidden | A root with hidden fields must disclose all of them for a chain check: the `_sd` digests do not say which field they hide (`src/disclose.ts:42-66`, `src/agentcert.ts:1114-1115`, `1163`). So a hidden limit of the parent reaches every sub-agent and relying party. An operator that hides limits should give the sub-agent its own certificate |
| Old gateway ignores `_meta["stet/delegation"]` | Operator runs 0.24; a 0.24 gateway without `--delegation` denies such a call, it never runs it as a plain call | A gateway before 0.24 runs it with the root's full mandate |

---

## 10. CLI and MCP surface

The name is `stet delegation`, not `stet delegate`: `stet issuer delegate` already means "the root signs an issuing key" (`src/issuer.ts:493`).

| Command | Purpose | Exit |
|---|---|---|
| `stet delegation create --to agent:<id> --to-key <pub.pem> --grant <grant.json> --ttl 1h [--max-depth 0] (--cert <cert.json> \| --parent <chain.json>) [--out chain.json]` | Sign one link with the folder key. Runs `verifyChain` on the result and writes nothing when it fails | 0 written, 1 refused (codes), 2 bad arguments |
| `stet delegation request --chain <chain.json> --action <a> (--args-file f [--canonical] \| --args-sha256 h) [--amount --currency] --executor-key <pem\|cert> [--out f]` | The sub-agent signs one call | 0, 2 |
| `stet delegation revoke <chain.json\|sha256> [--reason ..]` | Write the revoke receipt in the enforcement folder | 0, 1 unknown link, 2 |
| `stet agent verify <chain.json> [--issuer --revoked --log --offline --strict --receipts --act]` | Existing command, new target type | 0 valid, 1 |
| `stet act check … --delegation <chain> --delegation-request <req>` | Existing command | 0 allow, 4 ask, 3 deny |
| `stet act record … --delegation <chain> --delegation-request <req>` | Existing command | 0, 1 |
| `stet gateway … --delegation [--signed-calls-only]` | Accept `_meta["stet/delegation"]` and `["stet/delegation_request"]` | |

MCP: no new tool. `stet_agent_verify` (`src/mcp.ts:170-171`) accepts a chain.

Opt-in switches: mandate field `delegation`; gateway flag `--delegation`; `.stet/config.yml` `delegation: { enabled: true }` for `stet act check`, read like `mandate.require_signature` (`src/config.ts:15`, `40`).

`AGENTS.md` gets two lines: never sign a delegation request with another agent's key, and never leave the chain out to get a call through.

---

## 11. Test plan

**Vectors** under `test/vectors/delegation/`, made by a new `scripts/make-delegation-vectors.ts` with the test root:
- Positive: one link; three links; P-256 delegate key; `one_of` child under `email_domain` parent; wildcard under wildcard; equal grant (`narrowed: false`); a log with create, two delegated calls and a revoke.
- Negative, one file per reason code of section 6. Also: a link with a key twice in the JSON; a chain that uses the member `certificate`; a link for another certificate with the same serial; a link signed by the gateway key; a child that drops a limit; child `ask` under parent `deny`; `d` under `*.d`; a port change; a window 1 second past the parent's; `max_depth` equal to the parent's; three children that together pass the parent's daily limit (the fourth call is `mandate_deny`); a request used twice; an `act` receipt whose create receipt comes later in the log.

**Property tests for `grantSubset`** (generated parent and child, a fixed seed):
1. Soundness: when `grantSubset` says ok, then for 1000 generated calls and equal `spentToday`, child `allow` implies parent `allow`, and child `ask` implies parent is not `deny`. The calls are built from both sides' literals, subdomains of listed domains, lengths at the limit and one above, amounts at each limit and 0.01 above.
2. Reflexive: `grantSubset(m, m)` is ok for every valid grant.
3. Transitive on generated triples.
4. Mutation: each single widening change turns ok into refuse (raise a number, add an uncovered entry, drop a rule or a limit, set `optional`, set `any`, change `on_fail` to `ask`, change a currency, add an action).
5. Narrowing changes keep ok (drop an action, lower a number, drop a list entry).
6. Run-time: for random chains and calls, the gateway decision is never less strict than the root mandate alone.

**For an independent reviewer to attack:**
- A grant that passes `grantSubset` and allows a call the parent denies, per construct.
- Normalisation gaps between `normDomainEntry` and `normHostEntry` (IDN, trailing dots, ports, IPv6).
- The same link read differently by two parsers (key twice, `__proto__`, number forms, key order with characters above U+FFFF).
- Use of a chain at a second gateway, or with another certificate of the same agent.
- A way to reach the root's full mandate from a sub-agent session.
- Budget: parallel calls, replicas, UTC day change, `error` outcomes.
- The cut log: remove a revoke receipt without a verify finding.
- Old verifier behaviour on every new artefact.

---

## 12. Build order

| PR | Content | Flag | Size (source + tests) |
|---|---|---|---|
| 1 | `src/delegation.ts`: types, shape check, `grantSubset`, link hash. Property tests. No caller. Spec text for the subset rule in AGENT-CERT.md | None needed: nothing calls it | 450 + 700 lines |
| 2 | Link and chain: sign, `verifyChain` steps 0 to 14, mandate field `delegation` (parser in `src/act.ts`, summary in `src/agentcert.ts`, both schemas), `stet delegation create`, `stet agent verify <chain>`, vectors, `schema/delegation.v1.schema.json` | Mandate field absent means refuse | 500 + 600 |
| 3 | Enforcement: call request, nonce store, `stet act check` and `record`, gateway `_meta`, run-time intersection, `spentTodayUnder`, receipt members, kind `delegate`, revoke, `--signed-calls-only`. RECEIPTS.md, GATEWAY.md, LIMITS.md, receipt schema | `--delegation`, config key | 600 + 900 |
| 4 | Audit side: `actProblemsAll` rules, `--act` checks, `stet report --audit` kind, audit-record mapping row, web verifier parity | Runs only when a receipt has `delegation` | 350 + 500 |

Each PR is safe alone: PR 1 and 2 change no decision; PR 3 changes a decision only with the flags on; PR 4 only reads. `src/delegation.ts` goes on the security-code list (`AGENTS.md:24`). Spec text goes in first (`AGENTS.md:23`).

**Out of scope for version 1:** sub-agents on another gateway or log (carve-out budgets); cross-operator links; deals by a delegate; a delegate as on-behalf requester; a published revocation list for links; hidden fields in grants; links signed by a person or by the gateway; more than 3 links; windows over 24 h.

---

## 13. Existing weaknesses found while reading

| # | Finding | Where |
|---|---|---|
| W1 | The mandate schema is not enforced at run time. Unknown top-level fields are ignored and `limits` is cast without a check. A typo (`"limit"`, or `"actoin"` inside an entry) removes a limit with no error. The schemas run only in tests | `src/act.ts:144-162`, `src/agentcert.ts:310`, `test/schema-validate.test.ts` |
| W2 | Mandates are read with `JSON.parse`: a key twice means the last one wins. `parseStrictJson` exists but is not used here | `src/act.ts:145`, `src/mandatesig.ts:34`, `src/gateway.ts:280`, `src/agentcert.ts:298` |
| W3 | Two limit entries for one action: the first wins, silently | `src/act.ts:92`, `src/act.ts:666` |
| W4 | `counterparties` is stored and shown, never enforced | `src/agentcert.ts:311`, `src/act.ts:85-126` |
| W5 | The mandate's `expires` is not in the certificate summary. `stet agent verify --receipts` cannot flag a call after the mandate ended | `src/agentcert.ts:67-78`, `308-315`; enforced only at `src/act.ts:86` |
| W6 | The daily limit is per folder. Replicas with their own folders each get the full limit. No shared store for spend. `LIMITS.md` does not say so | `src/act.ts:205-213`, `GATEWAY.md:129`, `LIMITS.md:24` |
| W7 | `stet agent verify --receipts` does not compare the receipt's `agent` with the certificate's agent id. Only the audit report does | `src/agentcert.ts:1127-1150`, `src/audit.ts:323` |
| W8 | `unwrap()` takes any object with a `certificate` member as a certificate wrapper, whatever its `type` | `src/agentverify.ts:106-109`, `src/killswitch.ts:197-201` |
| W9 | Unknown fields in `mandate` and `mandate.summary` are not refused by the code, and `summary.actions` and `summary.limits` are not type-checked. The schema says `additionalProperties: false`. So "older verifiers reject unknown fields" is not true for the summary | `src/agentcert.ts:1053-1080`, `schema/agent-cert.v1.schema.json:219`, `226` |
| W10 | A limit with 9 or more decimals passes the mandate schema but makes `compareDecimal` throw inside `decide`. In the gateway that call is not in a `try`. What the client then gets, and whether a receipt is written, is to check | `schema/mandate.v1.schema.json:23-24`, `src/deal.ts:78`, `87`, `src/act.ts:96-99`, `src/gateway.ts:412` |
| W11 | Nonce files for signed requests are never removed | `src/onbehalfcheck.ts:68-78` |
| W12 | The code comment says keys sort by code point; the spec says UTF-16 code unit; the code does UTF-16 | `src/keys.ts:9`, `RECEIPTS.md:342` |
| W13 | The gateway does not authenticate its client. Any client that reaches it is the agent | `src/gateway.ts:347-361`, `GATEWAY.md:99` |

W1, W2, W3 and W9 matter most for this plan: the subset proof is only as good as the parse of the parent mandate. I recommend fixing W1 to W3 before PR 3 (strict parse, refuse unknown fields and duplicate limits), as its own small PR.

---

## 14. Open decisions for the owner

1. **Strict subset or ⊆.** Recommendation: ⊆ on mandate fields, always strict on depth and time, report `narrowed` per link. Read the CSA draft text first.
2. **Who signs a link.** Recommendation: the delegator's agent key, with the audience bound to the enforcement point. The other choice is that the gateway signs every link; it is safer against a stolen receipt key but needs a mint service in the gateway.
3. **Receipt form for create and revoke.** Recommendation: a new kind `delegate`, minimum verifier 0.24, older verifiers fail loudly. The other choice is an `act` receipt with a reserved action that the mandate must list; older verifiers then accept it silently.
4. **Limits.** Recommendation: window at most 24 h, at most 3 links, mandate default depth 1.
5. **Binding dishonest sub-agents and other gateways.** Recommendation: ship `--signed-calls-only` in PR 3 and say plainly that without it the narrowing binds honest sub-agents only; refuse other gateways in version 1 and design carve-out budgets later.

### Critical Files for Implementation
- /tmp/stet-delegation-design/src/act.ts (`decide`, `parseMandate`, `spentToday`, `actProblemsAll`; path as in the planned clone, which I did not create)
- /tmp/stet-delegation-design/src/argrules.ts (rule kinds and matchers that `grantSubset` must mirror)
- /tmp/stet-delegation-design/src/gateway.ts (`Gateway.call`, `_meta` keys, `GatewayReason`, the lock)
- /tmp/stet-delegation-design/src/onbehalf.ts and /tmp/stet-delegation-design/src/onbehalfcheck.ts (request format, nonce store to reuse)
- /tmp/stet-delegation-design/src/agentcert.ts (`MandateSummary`, `certShapeProblems`, `checkReceipts`, `verifyCert`) and /tmp/stet-delegation-design/src/agentverify.ts (`unwrap`, `verifyTarget`)