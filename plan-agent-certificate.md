# Stet Certified Agent: plan (05.12.2026, rope=2)

Status: APPROVED (Malte, 05.12.2026). Decisions: seller and owner = Vantar Group LLC (no new entity); prices as in section 4.1; the trademark is not filed yet, so no (R) symbol and no "registered" (TM at most). T2 to T10 are built on branch `agent-cert`. This public copy leaves out private notes (investors, personal finances, local file paths).
The existing `plan.md` (v0.1 to v0.3 build plan) stays as it is.

Direction (Malte, 05.12.2026): Stet is a for-profit business. Vantar Group LLC owns the standard, the mark, the issuing key and the registry. The code stays MIT for adoption. The goal is the dominant company for agent trust, not a quick pilot. The nonprofit / Let's Encrypt / "nobody owns the trust layer" model is dropped.

## 0. The answer in 10 lines

1. A "Stet Certified Agent" certificate is one signed JSON file per agent: who owns the agent, what it may do and up to which amount, where its checked facts are, which key signs its receipts.
2. Vantar Group LLC owns the Stet Standard (spec text and versions), the "Stet Certified" mark, the Stet root key and the registry. The code (CLI, verify library, MCP tool) stays MIT, so every agent stack can read and check certificates for free.
3. Only certificates that chain to the Stet root show "Stet Certified". Other parties can only issue as **licensed Stet auditors** under our root.
4. Four revenue lines: certificate issuing per agent, registry and verification API for platforms, audits, auditor licenses (fee plus royalty per certificate).
5. Levels: Self-declared (free), Verified (USD 1,500 per agent per year), Audited (from USD 12,000 per agent per year).
6. A buyer runs `npx @stetdev/stet agent verify <agent>`, opens `https://<registry>/a/<id>`, or calls the MCP tool `stet_agent_verify`.
7. The moat is the registry: every issued, renewed and revoked certificate plus receipt history in one signed public log. Buyers check there, so operators must be there.
8. v0 is static files on Cloudflare Pages and a manual check by Malte. Automation and a paid API come when volume needs them.
9. Demand side first: make platforms, procurement and insurers REQUIRE the certificate. First 3: plsintro (own network), Matproof (vendor evidence), AIUC (insurer).
10. Keep the name Stet. No trademark or competitor clash found in AI (section 9).

## 1. Market check (web research, 05.12.2026)

| Name | What it certifies or does | Who pays | Public price |
|---|---|---|---|
| **AIUC-1** (AI Underwriting Company) | A specific AI agent or system: security, safety, reliability. AIUC runs evals and red-teaming, an accredited auditor (Schellman) audits. Valid 1 year, retests every quarter. Certified: Cursor, Fin, ElevenLabs, Harvey, UiPath, KPMG, Sierra. AIUC also sells the agent insurance. [aiuc-1.com](https://www.aiuc-1.com/), [Fortune](https://fortune.com/2025/07/23/ai-agent-insurance-startup-aiuc-stealth-15-million-seed-nat-friedman/), [zeltser.com](https://zeltser.com/aiuc-1-cert) | The agent vendor | Not published ([soc2auditors.org](https://soc2auditors.org/frameworks/aiuc-1/)). 4 to 8 weeks. |
| **ISO/IEC 42001** | The AI management system of a whole company, not one agent | The company | Audit fee about USD 6k to 15k for small companies, first year all-in about USD 15k to 75k (vendor estimates: [Advisera](https://advisera.com/articles/iso-42001-certification/), [isms.online](https://www.isms.online/iso-42001/certification/certification-cost/), [Vanta](https://www.vanta.com/collection/iso-42001/iso-42001-certification-cost)) |
| **Google AP2** | No certificate. Signed mandates as verifiable credentials: Intent Mandate (rules for human-not-present buys), Cart Mandate (exact cart, signed by the user), Payment Mandate. Open protocol. [ap2-protocol.org](https://ap2-protocol.org/), [Google Cloud blog](https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol/) | Free protocol | n/a |
| **Visa Trusted Agent Protocol** | Merchants recognize trusted agents by signed HTTP requests (HTTP Message Signatures, Web Bot Auth, built with Cloudflare). Agent-bound tokens. [Visa press release](https://corporate.visa.com/en/sites/visa-perspectives/press-releases/visa-unveils-trusted-agent-protocol-for-ai-commerce.html), [Visa developer](https://developer.visa.com/capabilities/trusted-agent-protocol/overview) | Network ecosystem | Not published |
| **Mastercard Agent Pay** | Registers and verifies agents before they transact, then issues agentic tokens tied to one agent and a policy. [Mastercard](https://www.mastercard.com/am/en/news-and-trends/stories/2025/agentic-commerce-framework.html), [Digital Commerce 360](https://www.digitalcommerce360.com/2025/10/16/visa-mastercard-both-launch-agentic-ai-payments-tools/) | Network ecosystem | Not published |
| **KYA vendors**: Persona, Sumsub, Entrust, Baselayer (USD 35M raise), Skyfire KYAPay | Bind an agent to a verified human or business. Skyfire: KYA identity tokens, IETF draft. [Persona](https://withpersona.com/lp/know-your-agent/), [Sumsub](https://sumsub.com/blog/know-your-agent/), [Crunchbase on Baselayer](https://news.crunchbase.com/ai/verifying-ai-agents-baselayer-35m-raise/), [Skyfire docs](https://docs.skyfire.xyz/docs/kyapay-tokens), [IETF draft](https://datatracker.ietf.org/doc/draft-skyfire-oauth-kyapay-token/) | Agent developers, merchants, payment firms | Not published (one unverified post mentions 0.50 USDC per Skyfire check; do not quote it) |
| **OpenID Foundation** | No certificate. AI Identity Management Community Group (whitepaper, NIST reply). AuthZEN WG drafts for MCP tool authorization (June 2026). IETF draft `draft-klrc-aiagent-auth`. [openid.net AIIM CG](https://openid.net/cg/artificial-intelligence-identity-management-community-group/), [AuthZEN drafts](https://openid.net/openid-foundation-advances-authorization-for-the-agent-era-with-new-authzen-working-group-drafts/) | Members | n/a |
| **Agentic AI Foundation** (Linux Foundation) | Home of MCP, goose, AGENTS.md. 305 members (Oct 2026). No agent certificate found. [LF press, Oct 2026](https://www.linuxfoundation.org/press/agentic-ai-foundation-surpasses-300-members-in-less-than-one-year) | Members | Membership fees (not checked) |
| Trademark marks seen in a quick search: PAN.AGENT (trust between humans and AI agents), AGENTSCORE (trust scoring and identity for agents). [Justia PAN.AGENT](https://trademarks.justia.com/998/91/pan-99891892.html), [Justia AGENTSCORE](https://trademarks.justia.com/996/93/agentscore-99693151.html) | Not checked further | | |

**What this means for Stet**

- AIUC-1 is the closest commercial model, and it proves the model works: one company writes the standard, certifies, and sells. AIUC certifies that the agent is safe. It does not publish a per-agent, machine-checkable record of owner, mandate, facts and receipts. Stet owns that record. Position Stet as the registry and evidence layer that AIUC, insurers and buyers read, not as a second safety audit.
- KYA vendors and card networks bind identity and payment tokens. They do not cover facts or receipts. Stet links to them (`links` field). Later they are partners or acquirers, not targets.
- AP2 already defines mandates. Stet does not compete with it for payments. The Stet mandate is a short summary plus a link and hash to the real mandate.
- Do not claim "nobody certifies agents". AIUC-1 does.
- Neutral bodies (OIDF, AAIF, IETF) work on agent identity and authorization protocols, not on a commercial certificate and registry. Stet uses their protocols where they exist (HTTP Message Signatures, AuthZEN) and owns the certificate and the registry on top.

## 2. Product definition

### 2.1 What Vantar owns and what stays open

| Part | Owner / license | Why |
|---|---|---|
| **Stet Standard** (spec text: AGENT-CERT.md, SPEC.md, RECEIPTS.md, schemas, version numbers) | Copyright Vantar Group LLC. Free to read and to implement for verify. Only Vantar publishes new versions. | One owner moves fast and decides what "Stet Certified" means. |
| Code: CLI, verify library, MCP tool, GitHub Action | MIT | Every agent stack checks Stet certificates at zero cost. Adoption of verify drives demand for issuing. |
| **"Stet" and "Stet Certified Agent" marks**, badge | Vantar Group LLC, trademark | Only Vantar and licensed auditors may use them. |
| **Stet root key** | Vantar Group LLC | Only certificates that chain to it are "Stet Certified". |
| **Registry and issuance log** | Run by Vantar. Read is public, data is ours. | The moat: one place where every buyer checks, plus the receipt and revocation history. |
| Self-declared certificates | Anyone can make them with the MIT code | Free funnel. They show "Self-declared, not checked by Stet". They are listed in the registry only if the operator registers (free). |
| Licensed auditors | Contract with Vantar | Scale without hiring. They check, Stet signs (or they sign with a sub-key under the Stet root that Vantar can revoke). |

Spec license detail: keep the spec files in the MIT repo, but add a `TRADEMARKS.md` and a header to the spec files: "Stet Standard, (c) Vantar Group LLC. You may implement it. 'Stet', 'Stet Certified' and the badge are trademarks of Vantar Group LLC." This needs a short lawyer check (Q8).

### 2.2 Certificate fields (`stet-agent-cert` v1)

```json
{
  "v": 1,
  "type": "stet-agent-cert",
  "serial": "sac_2026_000001",
  "level": "verified",
  "agent": {
    "id": "agent:acme.com/support-bot",
    "name": "Acme support bot",
    "purpose": "Answers customer questions and issues refunds",
    "receipt_key": "<Ed25519 SPKI PEM: the key that signs this agent's Stet receipts>",
    "runtime": { "model": "declared: claude-…", "host": "declared: AWS eu-central-1" },
    "autonomy": "acts_alone | human_approves_over_limit | human_in_loop"
  },
  "operator": {
    "legal_name": "Acme Inc.",
    "jurisdiction": "US-DE",
    "registration_id": "1234567",
    "domain": "acme.com",
    "contact": "security@acme.com",
    "responsible_person": "person:jane.doe@acme.com"
  },
  "mandate": {
    "summary": {
      "actions": ["answer_questions", "issue_refund"],
      "limits": [{ "action": "issue_refund", "max_per_action": "250.00", "max_per_day": "2000.00", "currency": "USD" }],
      "counterparties": "customers of acme.com",
      "human_approval_over": "250.00 USD"
    },
    "uri": "https://acme.com/.well-known/stet-mandates/support-bot.json",
    "sha256": "<hash of the full mandate document>",
    "format": "stet-mandate-v1 | ap2-intent-mandate | other",
    "signed_by": "person:jane.doe@acme.com"
  },
  "facts": { "origin": "acme.com", "key_sha256": "<hash of the stet.json key>" },
  "receipts": { "uri": "https://acme.com/.well-known/stet-receipts/", "head_sha256": "<last receipt line hash at check time>" },
  "links": [{ "kind": "aiuc-1 | visa-tap | mastercard-agent-pay | kya", "ref": "…" }],
  "checks": [
    { "id": "entity", "result": "pass", "on": "2026-12-10", "by": "auditor:stet", "evidence_sha256": "…" },
    { "id": "domain", "result": "pass", "method": "well-known nonce" },
    { "id": "key_possession", "result": "pass" },
    { "id": "mandate_signed", "result": "pass" },
    { "id": "receipts_chain", "result": "pass", "lines": 120 }
  ],
  "auditor": { "id": "auditor:stet", "license": null },
  "issued": "2026-12-10T12:00:00Z",
  "not_before": "2026-12-10",
  "expires": "2027-03-10",
  "status_uri": "https://<registry>/v1/agents/sac_2026_000001.json",
  "issuer": { "name": "Vantar Group LLC (Stet)", "key_id": "stet-issuing-2026-1" },
  "sig": "<Ed25519 over canonical JSON of all other fields, same rules as RECEIPTS.md>"
}
```

Rules:
- Same canonical JSON and Ed25519 rules as `RECEIPTS.md`. No new crypto code.
- Evidence (register extracts, call notes) never goes into the certificate. Only `evidence_sha256`. Evidence stays private in Vantar's evidence folder per serial (not in this repo).
- `agent.receipt_key` links the certificate to the receipts. A buyer can check a receipt log against the certificate with no other trust.
- Declared fields (`runtime`, `purpose`) say "declared". The certificate states what was checked, nothing more.
- `auditor` names who did the checks: `auditor:stet` (Vantar) or a licensed auditor with its license id.

### 2.3 Levels

| Level | Who signs | What is checked | Shows the mark | Price |
|---|---|---|---|---|
| **Self-declared** | The operator's own key | Nothing by Stet. Format and signature valid. | No. Label: "Self-declared, not checked by Stet" | Free |
| **Verified** | Stet issuing key | Legal entity, domain control, key possession, mandate signed by a named responsible person, receipts chain valid, 30-minute call | "Stet Certified Agent: Verified" | USD 1,500 per agent per year |
| **Audited** | Stet issuing key (Stet or licensed auditor did the work) | All of Verified, plus: 30 days of receipts reviewed, mandate limits tested in a sandbox, facts folder `stet check --strict` clean, quarterly re-review | "Stet Certified Agent: Audited" | From USD 12,000 per agent per year (quote) |

### 2.4 Validity, renewal, revocation

- **Validity:** 90 days for every level. Short life limits damage and makes the registry the live source of truth. It also brings the operator back to the registry 4 times a year.
- **Renewal:** the yearly fee covers 4 renewals. A renewal re-runs the machine checks (domain nonce, key possession, receipts head moved, mandate hash the same). Human review: once a year (Verified), every quarter (Audited). In v0 Malte runs renewals by hand (about 15 minutes each).
- **Mandate change:** new mandate hash = new certificate (machine re-issue if limits go down, review if limits go up).
- **Revocation:** reasons `key_compromise`, `mandate_breach`, `operator_request`, `non_payment`, `misstatement`. It goes into `revoked.json` (signed, max cache 1 hour) and into the issuance log. `stet agent verify` checks it online. Offline verify says "revocation not checked".

### 2.5 Registry, log, verify page, API

v0: static files on Cloudflare Pages (free tier). Issuing happens offline on Malte's Mac, a git push publishes.

| Path | Content |
|---|---|
| `/.well-known/stet-issuer.json` | Root public key, current issuing keys and auditor sub-keys with validity, each signed by the root |
| `/v1/agents/<serial>.json` | The certificate plus status (`active`, `revoked`, `expired`) |
| `/v1/index.json` | Agent id and domain to serial map |
| `/v1/revoked.json` | Signed revocation list |
| `/v1/log.jsonl` | Append-only issuance log: one signed, hash-chained line per issue, renew, revoke |
| `/a/<serial>` and `/a/<domain>/<agent>` | Human verify page: owner, level, mandate summary, limits, expiry, status, "verify yourself" command |
| `/badge/<serial>.svg` | Badge for the operator's site, links to the verify page |

v1 (paid API, section 4): a Cloudflare Worker in front of the same data with API keys, search, bulk verify, webhooks on revoke and expiry, receipt history per agent, SLA.

The operator also publishes `https://<domain>/.well-known/stet-agent.json` (its agent serials). This proves domain control and lets `stet agent verify acme.com` find the agents. Same discovery pattern as `stet publish`.

## 3. How a buyer verifies an agent

| Buyer | Action |
|---|---|
| Person | Open `https://<registry>/a/acme.com/support-bot`. Green: level, owner, mandate limits, expiry, not revoked. |
| Developer, CI, insurer | `npx @stetdev/stet agent verify agent:acme.com/support-bot` (also a serial, a domain, a certificate URL, or a file). Exit 0 = valid. JSON when piped. |
| Another agent | MCP tool `stet_agent_verify { target }`. Returns `valid`, `level`, `operator`, `mandate.summary`, `reasons[]`. |
| Auditor or insurer with receipts | `stet agent verify <target> --receipts receipts.jsonl`: checks every receipt with `agent.receipt_key`, the chain, and the mandate hash. |
| Platform at volume (v1) | Registry API: `GET /v1/verify?agent=…` with an API key, webhooks on revoke. |

`verify` checks, in order: signature by an issuing key, issuing key signed by the pinned Stet root and valid on the issue date, not expired, not revoked, serial present in the log, operator domain lists the serial. One reason code per failure: `bad_signature`, `untrusted_issuer`, `expired`, `revoked`, `not_in_log`, `domain_mismatch`, `self_declared`.

Later (v1): agents sign HTTP requests with `receipt_key` and send `Stet-Agent: <certificate URL>`, aligned with HTTP Message Signatures / Web Bot Auth, which Visa and Mastercard also use.

## 4. Business model

### 4.1 Revenue lines and prices

| Line | Price | Why this number |
|---|---|---|
| **Issuing: Verified** | USD 1,500 per agent per year. 10-agent pack USD 12,000 per year. Enterprise (unlimited agents of one operator): from USD 50,000 per year. | About 3 hours of manual work in year 1, later minutes when automated. Far below an ISO 42001 audit (USD 6k to 15k fee). Small enough for a card payment. |
| **Issuing: Audited** | From USD 12,000 per agent per year, quoted | About 3 to 4 days of work per year. Same band as a small ISO 42001 audit, but per agent and with live receipts. |
| **Registry and verification API** | Verify through CLI, MCP and the verify page: free, always. API: free up to 10,000 calls per month. Platform: USD 1,000 per month (bulk verify, webhooks, receipt history, 99.9% SLA). Insurer data feed: from USD 25,000 per year. | Free verify spreads the mark. Platforms and insurers that build on the registry pay for volume, uptime and history. |
| **Audits** | Audited level work, plus incident review after a mandate breach (from USD 5,000) | Revenue per hour is high, it also trains the checklist that auditors will use. |
| **Auditor licenses** | USD 10,000 per year per firm plus USD 300 royalty per certificate issued through them | Lets audit firms (SOC 2 / ISO firms, ZeroSlide-type agencies) sell Stet certificates. Scales issuing without Vantar staff. Schellman for AIUC-1 is the pattern. |
| **Marketplace / network partnership** | Revenue share, or a per-agent fee the platform pays to list "Stet Certified" agents | Only after the first marketplace requires the certificate. |

Prices in USD, invoiced by Vantar Group LLC (Stripe). No public discount or pilot price. Prices to review after the first 10 sales.

### 4.2 Who must REQUIRE the certificate

A certificate only sells when a buyer asks for it.

1. **Marketplaces and agent networks** that let agents act for people: "only Stet Certified agents may negotiate, buy or pay here".
2. **Enterprise procurement and compliance**: "send your Stet certificate" as the answer to the agent part of a vendor security questionnaire, and as EU AI Act log evidence.
3. **Insurers and underwriters** of agent risk: certificate plus receipts = underwriting data, a premium discount, and claims evidence.
4. **Payment and identity networks** (later): a Stet certificate as one input to agent registration (Mastercard Agent Pay registers agents first).

### 4.3 First 3 demand-side targets

| # | Target | Why first | Ask |
|---|---|---|---|
| 1 | **plsintro / Zeroslide Match** (Malte's own agent network, agents negotiate for people) | Malte controls it. It can require the certificate now. It gives the first public "required by". | Agents that act for people must show Stet Verified. Self-declared allowed with a visible label. |
| 2 | **Matproof** (compliance SaaS) | Matproof customers must check their AI vendors. Matproof can accept a Stet certificate as evidence in its vendor and AI controls. | One Matproof control that reads a Stet certificate URL and shows the result. Keep within Matproof claim rules. |
| 3 | **AIUC (insurer and AIUC-1)** via a warm intro | AIUC needs quarterly retest data. Stet receipts plus the certificate are that data. | Partnership: AIUC-1 agents carry a Stet certificate with an `aiuc-1` link; Stet receipts as retest evidence; insurer data feed. |

Supply side (who pays first): ZeroSlide agent clients (each agent ZeroSlide builds ships with Stet Verified as a line item), then US agent startups that sell to enterprises. No cold email to German recipients (Abmahnung rule).

## 5. Path to the dominant company

The 90-day revenue limit does not apply to Stet (Malte 05.12.). The phases below still start with a manual paid certificate, because the first sale tests the price and the checklist.

| Phase | Time | Goal | Key actions | Exit metric |
|---|---|---|---|---|
| **0. First paid certificates** | Dec 2026 to Feb 2027 | Prove that someone pays for the mark | Build v0 (section 6). Certify our own agents as references (AppealHound phone agent, plsintro agent, marked as ours). Sell Verified to ZeroSlide clients and US agent startups. plsintro requires it. | 5 paid certificates, 1 "required by" |
| **1. Required by** | Q1 to Q2 2027 | Buyers ask for it | Matproof control live. 3 outside platforms or procurement teams require it. Paid API v1. Trademark filed. Funding round (Q1). | 50 paid agents, 3 outside "required by" |
| **2. Auditor network** | Q2 to Q4 2027 | Scale issuing without staff | License 3 to 5 audit firms (SOC 2 / ISO / AI assurance). Auditor sub-keys under the Stet root. Audited level with insurer input. Automated renewals. | 500 certified agents, 1 insurer feed |
| **3. Default** | 2028 | "Is it Stet Certified?" is the normal question | Integrations: MCP and A2A clients show the Stet status, payment and KYA partners accept it. Receipt history as risk data product. | Registry is where agent trust is checked |

### Manual "Verified" process (Phase 0, about 3 hours per agent)

Checklist file: `CHECKLIST.md` in Vantar's private Stet folder (create at the first sale). This checklist later becomes the auditor manual.

1. **Intake.** Operator sends legal name, registration id, domain, agent id, purpose, mandate file, `receipt_key`. Operator runs `stet agent init` and sends `request.json`.
2. **Payment.** Stripe link paid before the review starts.
3. **Entity.** Check the company in the official register (US state register, Companies House, OpenCorporates). Save a PDF as evidence.
4. **Responsible person.** 30-minute video call with the named person. Check the name against the register or LinkedIn and the company email domain. Walk through the mandate and the limits.
5. **Domain.** Stet sends a nonce. Operator puts it into `https://<domain>/.well-known/stet-agent.json`. Stet runs `stet agent check-domain`.
6. **Key possession.** Operator runs `stet agent prove --nonce <n>`. Stet verifies the signature with `receipt_key`.
7. **Mandate.** The responsible person signs the mandate (`stet sign` on the mandate file, or an AP2 mandate reference). Stet records the hash.
8. **Receipts.** Operator sends a sample of at least 20 receipt lines. Stet runs `stet receipts verify --file … --key …`.
9. **Issue.** Malte runs `stet issuer issue request.json --level verified --checks checks.yml --key -` with the issuing key from 1Password. Push to the registry repo.
10. **Deliver.** Send the verify link, the badge snippet, and the renewal date. Log the sale in the Master OS sheet.

## 6. Technical plan

Rope-length for implementation: **2** (new feature). Issuer key handling is security: T4, T11 and T12 are rope 1 (Malte reviews before merge).
Branch `agent-cert`, one PR per phase. Version 0.4.0. No new dependencies (Node crypto has Ed25519; `yaml`, `zod` exist).

### 6.1 Files

| Path | New / change | Content |
|---|---|---|
| `AGENT-CERT.md` | new | Spec: fields, levels, canonical signing (points to RECEIPTS.md), trust chain (root, issuing keys, auditor sub-keys), verify steps and reason codes, revocation, log format, domain proof. Header: Stet Standard, (c) Vantar Group LLC. |
| `TRADEMARKS.md` | new | Who may use "Stet", "Stet Certified", the badge. Implementing the spec is allowed, the marks are not. |
| `schema/agent-cert.v1.schema.json` | new | JSON Schema for the certificate, `additionalProperties: false` |
| `schema/mandate.v1.schema.json` | new | Minimal Stet mandate: actions, limits (decimal strings + currency), counterparties, human approval threshold, expires, signed_by |
| `schema/issuer.v1.schema.json` | new | Root, issuing key and auditor sub-key documents |
| `schema/log-entry.v1.schema.json` | new | Issuance log line: `v`, `seq`, `ts`, `event` (issue, renew, revoke, key), `serial`, `cert_sha256`, `reason`, `prev`, `sig` |
| `src/keys.ts` | new | `loadPrivateKey(pathOrStdin)`, `signWith(privPem, body)`, `verifyWith(pubPem, body, sig)`. Shared canonical sign/verify moves here; `receipts.ts` re-exports, so nothing else breaks. |
| `src/trust.ts` | new | Pinned Stet root public key(s); `STET_TRUST_ROOTS` env override only for tests |
| `src/agentcert.ts` | new | Types, `buildRequest`, `selfDeclare`, `issueCert`, `verifyCert(cert, {roots, issuerDoc, revoked, log, on})` with reason codes |
| `src/issuer.ts` | new | `keygen` (root, issuing, auditor), `delegate` (root signs a key with validity and role), `revoke`, log append |
| `src/registry.ts` | new | `buildRegistry(stateDir, outDir)`: agents/*.json, index.json, revoked.json, log.jsonl, `/a/` HTML pages, badge SVG, `_headers` (CORS *, short cache for revoked.json) |
| `src/agentverify.ts` | new | Resolve target (serial, agent id, domain, URL, file), fetch from registry, run `verifyCert`, optional `--receipts` check with the existing `verifyLines` |
| `src/cli.ts` | change | `agent` and `issuer` command groups, help text, version 0.4.0 |
| `src/mcp.ts` | change | Tool `stet_agent_verify` (read-only, network) |
| `src/receipts.ts` | change | Use `src/keys.ts`. No receipt format change in v0. |
| `scripts/make-agent-cert-vectors.ts` | new | Test vectors with a test root (never the real root) |
| `test/vectors/agent-cert/` | new | `root.pub.pem`, `issuer.json`, `valid.json`, `tampered.json`, `expired.json`, `revoked.json` + `revoked-list.json`, `wrong-root.json`, `log.jsonl` |
| `test/agentcert.test.ts` | new | Unit tests (list below) |
| `test/registry.test.ts` | new | Build registry into a temp dir, serve with `Bun.serve`, verify by serial, by domain, after revoke |
| `README.md`, `VISION.md`, `AGENTS.md`, `skills/stet/SKILL.md`, `website/index.html`, `package.json` | change | Section 8 (exact new text) plus "Certify an agent" / "Verify an agent" sections; agent rule: verify a counterparty before acting on its offer |
| Repo `Vantar-AI/stet-registry` | new, separate, private source | Output of `stet issuer registry build`, Cloudflare Pages project, CI runs `stet issuer registry verify` on every push |
| Later: `Vantar-AI/stet-registry-api` | new, private | Cloudflare Worker for the paid API (Phase 1). Closed source: this is the business, not the standard. |

### 6.2 CLI commands

Operator side:
```
stet agent init --id agent:<domain>/<name> --operator "<legal name>" --domain <d> --mandate <file> [--purpose ..]
      -> writes .stet/agent/request.json (uses the existing .stet/keys as receipt_key)
stet agent self-declare            -> self-declared certificate signed with the operator key
stet agent prove --nonce <n>       -> signature for the key possession check
stet agent well-known --out <dir>  -> .well-known/stet-agent.json (serials + domain nonce)
stet agent verify <serial|agent-id|domain|url|file> [--receipts f.jsonl] [--offline] [--registry <url>]
stet agent show <target>           -> human summary
```
Issuer side (public code, useless without the Stet key):
```
stet issuer keygen --root|--issuing|--auditor --out <dir>
stet issuer delegate --root-key - --pub <pem> --role issuing|auditor --valid-until <date>
stet issuer issue <request.json> --level verified|audited --checks checks.yml --key - --state <dir>
stet issuer renew <serial> --key - --state <dir>
stet issuer revoke <serial> --reason <r> --key - --state <dir>
stet issuer registry build --state <dir> --out <dir>
stet issuer registry verify <dir|url>
stet agent check-domain <domain> --nonce <n>
```
`--key -` reads the private key from stdin, so it never touches disk:
`op read "op://Vantar/stet-issuing-2026-1/private.pem" | stet issuer issue …` (never add `2>&1` to `op read`).

### 6.3 Key management for OUR keys

| Key | Where | Use | Rotation |
|---|---|---|---|
| Stet root (Ed25519) | Created once on Malte's Mac. Private key in 1Password (Vantar vault) plus one paper backup in a safe. Never on a server, never in CI. Phase 1: move to a hardware key (YubiKey PIV, Ed25519 on firmware 5.7+). | Signs issuing and auditor key documents only | 10 years. Public key pinned in `src/trust.ts`. |
| Issuing key (Ed25519) | 1Password item, read through stdin at issue time | Signs certificates, revocations, log lines | 1 year. Old keys stay in `stet-issuer.json` so old certificates still verify. |
| Auditor sub-keys (Phase 2) | Held by each licensed auditor | Sign certificates for their clients, role `auditor` | 1 year, revocable by Vantar at once (license end) |
| Test root | `test/vectors/agent-cert/` (public key only; `.gitignore` allows only public `.pem`) | Tests only | n/a |

Compromise plan: root signs a revocation of the issuing key in `stet-issuer.json`, re-issue all active certificates with a new issuing key, write the incident into the log.

### 6.4 Tests

- valid certificate verifies against the test root
- one changed field gives `bad_signature`
- issuing key not signed by a pinned root gives `untrusted_issuer`; issuing key expired before the issue date gives `untrusted_issuer`
- auditor sub-key with role `auditor` verifies; a revoked auditor key gives `untrusted_issuer`
- after `expires` gives `expired`
- serial in `revoked.json` gives `revoked`; a tampered `revoked.json` is rejected
- serial missing from the log, or a broken log chain, gives `not_in_log`
- self-declared certificate: format valid, `level` = `self_declared`, the mark is never shown
- `--receipts`: receipts signed with `receipt_key` pass; receipts from another key fail
- domain proof: `.well-known/stet-agent.json` without the serial gives `domain_mismatch`
- registry build is deterministic (same state, same bytes)
- MCP smoke test: `stet_agent_verify` returns the same JSON as the CLI
- existing 3 test files and `tsc --noEmit` stay green; `act` on all CI jobs before push

### 6.5 Task list (smallest shippable first)

**v0: issue and verify by hand (Phase 0)**
- [ ] T1 Malte answers the open questions (section 10).
- [ ] T2 Doc changes from section 8 (VISION, README, website, package.json) in one PR. Malte approves the text.
- [ ] T3 `AGENT-CERT.md`, `TRADEMARKS.md` + 4 schemas. Malte reads the field list.
- [ ] T4 `src/keys.ts` (move canonical sign/verify), `receipts.ts` uses it, old tests green. `src/trust.ts` + `src/issuer.ts` (keygen, delegate) + tests with a test root. (rope 1)
- [ ] T5 `src/agentcert.ts`: request, self-declare, issue, verify with reason codes + tests + vectors script.
- [ ] T6 Issuance log + revocation list + tests.
- [ ] T7 `src/registry.ts`: static build (JSON, `/a/` pages, badge, `_headers`) + `registry verify` + tests.
- [ ] T8 `src/agentverify.ts` + `stet agent verify` (serial, id, domain, URL, file, `--receipts`) + local-server test.
- [ ] T9 CLI wiring for `agent` and `issuer`, help text, JSON output, exit codes.
- [ ] T10 MCP tool `stet_agent_verify` + smoke test. README, AGENTS.md, skill. Version 0.4.0. PR, `act` on all jobs.
- [ ] T11 Malte creates the real root and the first issuing key (Claude gives exact commands, Malte runs `op` himself). Pin the root in `src/trust.ts` in a separate PR. (rope 1)
- [ ] T12 Create `Vantar-AI/stet-registry`, Cloudflare Pages project, registry domain. (rope 1)
- [ ] T13 Issue the 2 reference certificates (AppealHound agent, plsintro agent).
- [ ] T14 `stet agent prove`, `stet agent well-known`, `stet agent check-domain`.
- [ ] T15 `CHECKLIST.md`, `checks.yml` template, certificate terms (after lawyer, Q8).
- [ ] T16 Offer page + Stripe payment link + intake form (Malte approves copy, writing rules apply).
- [ ] T17 plsintro reads `stet agent verify` and shows and requires the status.
- [ ] T18 `issuer renew` + reminder 14 days before each expiry (server `at` or cron on matproof-prod, with kuma monitor).

**v1: required by (Phase 1)**
- [ ] T19 Paid registry API (Cloudflare Worker, API keys, bulk verify, webhooks, receipt history). Stripe metered billing.
- [ ] T20 Receipts v2: optional `action` field (type, amount, currency, counterparty) + new test vectors, so `verify --receipts` checks that no receipt went over the mandate limit.
- [ ] T21 Signed HTTP requests (`Stet-Agent` header, HTTP Message Signatures).
- [ ] T22 Client-side verify on the `/a/` page (WebCrypto Ed25519).
- [ ] T23 Matproof control that reads a Stet certificate.

**v2: auditor network (Phase 2)**
- [ ] T24 Auditor sub-keys, `auditor` field checks, license revoke flow.
- [ ] T25 Auditor portal (intake, checklist, evidence hashes, submit to issue).
- [ ] T26 Audited level: sandbox limit tests, 30-day receipts review tooling.
- [ ] T27 Insurer data feed (receipts statistics per certified agent, with operator consent).

### 6.6 Costs (Rule 4)

| Item | Cost | Return and when |
|---|---|---|
| Registry hosting (Cloudflare Pages) | USD 0 | Needed for the first sale |
| Registry domain | about USD 15 to 70 per year, depends on the name (not checked) | A mark on a `pages.dev` address looks weak. Needed before the first sale. |
| US trademark "STET" and "STET CERTIFIED AGENT" | USPTO fee per class, about USD 350 (2025 fee table, check before filing), plus a lawyer clearance search | The mark is the business. File in Phase 0, before public launch. |
| Lawyer: certificate terms, liability cap, spec license header | unknown, ask for a fixed quote | Needed before the first sale |
| Claude build time | about 5 days for v0 | First paid certificate in Phase 0 |

## 7. Risks

- **Owned versus neutral.** Big buyers often prefer neutral standards (OIDF, AAIF, IETF). A neutral body could publish a similar agent certificate. Answer: own the registry, the receipt history and the auditor network, which a standards body does not run; keep the verify code MIT; adopt neutral protocols underneath.
- **Big players.** Visa, Mastercard, AIUC, Persona can add the same fields. Stet's edge: facts plus mandate plus receipts in one checkable record and one public log. Partner first, they are also the likely acquirers.
- **Liability.** A certified agent can still do harm. Terms must say: Stet certifies only the listed checks, not that the agent is safe. Liability cap = fees paid. E&O insurance for Vantar once revenue exists.
- **Conflict of interest.** If ZeroSlide builds an agent and Stet certifies it, buyers can doubt the check. Disclose "built by ZeroSlide" in the certificate, or let a licensed auditor check ZeroSlide-built agents later.
- **Key loss.** A leaked root ends the mark. Root offline, hardware key in Phase 1, public log.
- **Time and cash.** Stet needs funding or ZeroSlide cash to reach Phase 2.

## 8. Changes to existing docs

All places in the repo that say nonprofit, neutral, foundation or Let's Encrypt (found with `rg -i "nonprofit|neutral|foundation|let's encrypt|nobody owns|open trust layer"`, excluding `node_modules`, `dist`):

| File, line | Now | New text |
|---|---|---|
| `VISION.md` line 3 | "The goal is bigger: a shared, open trust layer for AI agents." | "The goal is bigger: the trust layer for AI agents. Any company can check any agent with one command." |
| `VISION.md` lines 31 to 35, section "How it is run" | "The model is Let's Encrypt: a neutral nonprofit owns the standard and the free tools, sponsors fund it, and anyone can build a business on top. Nobody owns the trust layer. / The goal is to bring the spec to a neutral home such as the Agentic AI Foundation (Linux Foundation), next to MCP and A2A." | "Stet is built and run by Vantar Group LLC. / **Open to check.** The code (CLI, verify library, MCP server, GitHub Action) is MIT. Anyone can read, verify and implement the format. / **Owned to issue.** The Stet Standard, the 'Stet Certified' mark, the Stet root key and the registry belong to Vantar Group LLC. Only Stet and licensed Stet auditors issue Stet Certified certificates. / **Public log.** Every certificate we issue, renew or revoke goes into a public, signed, append-only log, so nobody must trust us blindly. / Stet builds on open protocols (MCP, A2A, HTTP Message Signatures, agent payment protocols) and does not replace them." |
| `VISION.md` table row "Public transparency logs" (line ~16) | "High-risk facts and receipts go into append-only public logs that anyone can audit." | keep, add a sixth level row: "**6. Certified agents** · One signed certificate per agent: owner, mandate, facts, receipts key. Issued by Stet, checked by anyone. · A TLS certificate for a website" |
| `README.md` line 7 | "Stet is Let's Encrypt for those facts." | "Stet puts a certificate on those facts." (rest of the paragraph stays) |
| `README.md` line 153, "Where this is going" | "The goal is an open trust layer for AI agents: checked facts, signed receipts, mandates and public logs, run by a neutral nonprofit. See VISION.md." | "Stet starts with facts in one folder. The goal is the trust layer for AI agents: checked facts, signed receipts, mandates, and Stet Certified agents that anyone can verify with one command. Stet is built by Vantar Group LLC. The code is MIT; 'Stet' and 'Stet Certified' are trademarks of Vantar Group LLC. See VISION.md." |
| `README.md` line 157, "Status" | "v0.2. MIT. Feedback and issues welcome." | "v0.3. Code: MIT. Stet Standard and marks: Vantar Group LLC (see TRADEMARKS.md). Feedback and issues welcome." (also fixes the stale version) |
| `website/index.html` line 47 | "Think Let's Encrypt, for company facts." | "Think TLS certificates, for company facts." |
| `website/index.html` line 44 | "Open source · MIT · v0.1" | "Open source code · MIT · v0.3" (stale version) |
| `website/index.html` lines 7 and 14 (meta and og description) | "... Open source, MIT." | keep "Open source code, MIT." No nonprofit claim here. |
| `plan.md` line 3 | "Core idea: Let's Encrypt for company facts." | Leave as it is. It is a dated build log (30.11.2026), not public copy. Malte said do not overwrite it. |
| `SPEC.md`, `RECEIPTS.md` | No nonprofit text found | Add one header line under the title: "Stet Standard. (c) Vantar Group LLC. You may implement this format. 'Stet' and 'Stet Certified' are trademarks of Vantar Group LLC." |
| `package.json` `description` | No nonprofit text | Optional: add "and certified agents" after v0.4 ships. |

Outside the repo: internal notes and the PRD are updated separately.

## 9. Name check

Keep **Stet**. A quick web and trademark search (Justia, 05.12.2026) found no "Stet" mark or company in AI software or agent verification. Nearby marks are different words (SET.AI, SETA AI, PAN.AGENT, AGENTSCORE). Weak points, not strong enough to rename:
- "stet" is a dictionary word (proofreading mark). As a mark for agent certificates it is arbitrary, which is fine, but a lawyer clearance search is needed before filing.
- npm blocked bare `stet`; the package is `@stetdev/stet`. Not a brand problem.
No rename options listed, because no strong reason was found. If the lawyer search finds a clash in class 9 or 42, fall back to choosing then.

## 10. Decisions (05.12.2026)

1. Entity: Vantar Group LLC owns the standard, the marks, the keys and the registry, and sells the certificates. No new entity now.
2. Prices: as in section 4.1.
3. Trademark: not filed yet. Use no (R) symbol and never "registered". TM at most, or no symbol.
4. Still open: registry domain (T12), lawyer for terms and the spec header (Q8), who checks in Phase 0, plsintro requirement.
