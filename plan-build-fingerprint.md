# Plan: build fingerprint, so a certificate notices when the agent changes

Status (07.12.2026): Tasks 1-7 DONE on branch `build-fingerprint`, plus renew (`stet issuer renew`, reason build_change|scheduled, `superseded`) and `stet act check|record` with PraisonAI hooks (Malte 07.12.: build everything, nothing left out). Review 1 (F-001..F-011) fixed. Review 2 on renew + act running. Then: Malte reviews `src/issuer.ts` and `src/agentcert.ts` renew code, tags 0.12.0.
Rope-length: 1 for Parts A to C (certificate and receipt signing code, independent review before the release tag). Rope 2 for Part E.

## Why

Today a Stet agent certificate binds the mandate (by hash) and the receipt key. It does not bind what decides how the agent behaves:

| Part of the agent | Bound today? |
|---|---|
| Mandate | Yes. A new mandate hash needs a new certificate. |
| Receipt key | Yes. |
| Model | No. `agent.runtime.model` is `declared:` text, never checked. |
| System prompt, tools, MCP servers, code | No. |
| Behaviour | A one-day sample (`behavior_facts`), see AGENT-CERT.md "Run it again for every renewal". |

So the operator can swap the model, change the prompt or add a payment tool, and the certificate stays valid for up to 90 days. A buyer, a site or an insurer cannot see the change.

Goal: a certificate that goes out of date by itself when the agent changes in a way that matters, without anyone revoking it.

## Rules

1. The certificate stores a fingerprint of the agent build: one hash over a small manifest (Part A).
2. Every receipt names the build it was made with (Part B). Receipts are already signed with the agent's receipt key.
3. `stet agent verify --receipts` compares the two. A material change makes the certificate invalid (`build_changed`). A minor change keeps it valid but marks a retest as due (`retest_due`).
4. A build change is never silent: the operator can renew quickly (Part C), but cannot keep the old certificate for the new build.
5. Stet states honestly how strong the proof is (Part D). Level 1 trusts the operator to report the build. Higher levels do not.

## Part A: the build manifest (`stet-build` v1)

New file `src/build.ts`. The operator lists the inputs once in `.stet/config.yml`:

```yaml
agent:
  build:
    model: { provider: anthropic, id: claude-sonnet-5-5-20261001 }   # a pinned snapshot
    prompts: [prompts/system.md, prompts/refunds.md]                  # hashed file by file
    tools:   [{ name: issue_refund, version: "2.3.1" }, { name: search_kb, version: "1.0.0" }]
    mcp:     [{ name: stet, version: "0.12.0" }]
    code:    { commit: auto }            # git HEAD, or { image: "ghcr.io/acme/bot@sha256:…" }
```

`stet agent build` writes `.stet/agent/build.json`:

```json
{
  "v": 1, "type": "stet-build",
  "model": { "provider": "anthropic", "id": "claude-sonnet-5-5-20261001" },
  "prompts": [{ "path": "prompts/system.md", "sha256": "…" }],
  "tools": [{ "name": "issue_refund", "version": "2.3.1" }],
  "mcp": [{ "name": "stet", "version": "0.12.0" }],
  "code": { "commit": "5b081d7…" },
  "mandate_sha256": "…",
  "material_sha256": "<hash of the material fields only>",
  "prompts_sha256": "<hash of the prompts list: material at audited>",
  "sha256": "<hash of the whole manifest>"
}
```

- Model aliases are refused (`latest`, `-latest`, ids without a date or version): a provider can change what an alias points to.
- Two hashes: `material_sha256` covers the fields that change what the agent may do or how it decides (model, tools, MCP servers, mandate). `sha256` covers everything. Which fields are material is open question 1.
- The manifest itself can stay private. The certificate carries only the hashes. With hidden fields (0.11) the operator can reveal the model id to one buyer only.

## Part B: receipts and the certificate carry the fingerprint

`src/receipts.ts`: new optional field `build_sha256` and `build_material_sha256` in `Receipt`, taken from `.stet/agent/build.json` or `STET_BUILD`. Same pattern as `mandate` / `mandate_sha256` today.

`src/agentcert.ts`: `AgentPart.build = { sha256, material_sha256, proof: "declared" | "signed" | "attested" }`. `buildRequest` reads it from `build.json`. `agent.runtime.model` stays for display.

`checkReceipts` / `verifyCert` (with `--receipts`), for receipts dated after `issued`:

| Receipt shows | Result |
|---|---|
| same `material_sha256` and same `sha256` | valid |
| same material, other `sha256` (prompt or code changed) | valid, warning + new status flag `retest_due` |
| other `material_sha256` | invalid, reason `build_changed` (details: first receipt id and time with the new build) |
| no build field | warning `build_unreported`. For `audited`: invalid. |

Without `--receipts`, verify cannot see a change. The output says so. The registry check of the receipts head (`receipts.head_sha256`) is the place to run it online later.

Schemas: `agent-cert.v1.schema.json`, `receipt` schema, new `build.v1.schema.json`. Test vectors for all four rows.

## Part C: renew after a change

- `stet agent diff` shows what changed between the certificate's build and the current `build.json`, with the class (material or minor).
- Minor: the operator runs `stet behave run` again (the GitHub Action can do it on every push) and sends a renew request with the new build and report. Stet re-issues with the same expiry. Log event `renew`, reason `build_change`.
- Material: same as a new certificate for `verified`. For `audited`, an auditor signs the change: they review the diff and the new behaviour report, not the whole agent again.
- Registry status page shows the current build hash and the date of the last build change.

## Part D: how strong the proof is (honest limits)

| `proof` | Who says which build runs | What it stops |
|---|---|---|
| `declared` (this plan) | The operator's own receipts | Honest mistakes and silent drift. NOT an operator who lies on purpose: it can keep writing the old hash. |
| `signed` (next) | The build pipeline signs the image (sigstore / SLSA provenance); the certificate names the image digest | A changed image without a new signature |
| `attested` (research) | The hardware: the agent runs in a TEE (AWS Nitro Enclaves, Intel TDX, NVIDIA confidential computing) and the attestation names the measured image | A lying operator, as far as the TEE holds |

The certificate and `stet agent verify` always print the proof level. AGENT-CERT.md "What a certificate does not prove" gets a line for `declared`.

## Part E: facts over time (idea from Zep's temporal graph)

An auditor or insurer asks: "On 3 March, which price was valid, and which one did the agent read?" Receipts already store the hash of each fact read. Missing: the timeline of a fact.

- New optional fact fields `supersedes` (sha256 of the previous version) and the existing `checked` / `expires` as the validity window.
- `stet get <fact> --as-of 2027-03-03` returns the version that was valid that day (from git history plus the chain).
- `stet receipts explain <receipt>` shows the fact version the agent read and whether it was valid at that moment.

Separate PR after A to C. No certificate code.

## How an auditor works with this

| When | Auditor does | Stet does |
|---|---|---|
| First certificate | Checks the agent once, signs certificate + build | Issues, logs |
| Every day | Nothing | Reads receipts, flags `build_changed` / `retest_due`, reruns behaviour tests if the operator set it up |
| Minor change | Nothing, if the rerun passes | Renews |
| Material change or failed test | Reviews the diff and the new report, signs or refuses | Suspends until then |
| Any time | Spot-checks receipts with the existing Merkle proofs | Serves proofs |

Like SOC 2 Type II instead of Type I: continuous evidence instead of one day.

## Tasks

| # | Task | Files | Done when |
|---|---|---|---|
| 1 | Build manifest + `stet agent build`, alias refusal | `src/build.ts`, `src/cli.ts`, `src/config.ts` | tests: same inputs = same hash; alias refused |
| 2 | Receipts carry build hashes | `src/receipts.ts`, RECEIPTS.md, receipt schema | old receipts still verify |
| 3 | Certificate field `agent.build` | `src/agentcert.ts`, AGENT-CERT.md, `agent-cert.v1.schema.json` | request + self-declare + issue carry it |
| 4 | Verify rows (valid / `retest_due` / `build_changed` / `build_unreported`) | `src/agentcert.ts` (`checkReceipts`, `verifyCert`), `src/agentverify.ts` | 4 test vectors pass |
| 5 | `stet agent diff` + renew reason `build_change` | `src/cli.ts`, `src/issuer.ts`, `src/registry.ts` | log line + registry status show the build |
| 6 | Docs: proof levels and limits | AGENT-CERT.md, README "Verify an agent" | Malte reads |
| 7 | Independent review agent on the diff, then tag | - | findings fixed before `git tag` |
| 8 | Part E (facts over time) | `src/search.ts`, `src/receipts.ts`, SPEC.md | separate PR |

Version: 0.12.0.

Repo rules (AGENTS.md) for this work:
- Spec first: RECEIPTS.md and AGENT-CERT.md change before the code.
- New vectors: `bun scripts/make-receipt-vectors.ts` and `bun scripts/make-agent-cert-vectors.ts` (test root only).
- `src/issuer.ts` (task 5) is security code: Malte reviews that change himself.
- `stet agent build` writes `.stet/agent/build.json`: add it to the list of commands that write.
- No new dependency in this plan. The `signed` proof level (sigstore) needs one: ask before that PR.
- Core still never calls an LLM, and `stet agent build` uses no network.

## Decisions (Malte, 07.12.2026)

1. **Material:** model, tools, MCP servers, mandate. The prompt is minor at `verified` and material at `audited`. An operator can mark prompts material at any level (`agent.build.prompts_material: true`).
2. **Price of a re-check:** Verified includes 4 re-checks per year, then USD 150 each. Audited: USD 1,500 per material change (the auditor reviews the diff and the new behaviour report).
3. **No grace period.** A material change makes the certificate invalid at once. The operator renews before the rollout: `stet agent diff`, renew request, new certificate, then deploy.
4. **Compatibility:** keep certificate v1 and add the optional field. AGENT-CERT.md says: "Verifiers before 0.12 reject certificates with `agent.build`."
