# Stet evidence v1

Stet Standard. (c) Vantar Group LLC. You may implement this format. "Stet" and "Stet Certified" are trademarks of Vantar Group LLC. See [TRADEMARKS.md](TRADEMARKS.md).

A Stet certificate says which checks passed. Other companies test agents too: red-team firms, guardrail and sandbox vendors, monitoring services. A `stet-evidence` statement lets such a tester sign what it tested, for which agent build, and with what result, with its own key. The certificate lists the statements by hash. The issuer and `stet agent verify` check each one against the key the tester publishes on its own domain.

Anyone can sign a statement. Only statements from a tester that the Stet root has accredited for that kind count for the audited level ([AGENT-CERT.md](AGENT-CERT.md#accredited-testers)). Others are shown with the label "not accredited".

Status: draft v1 (stet 0.13). Schemas: [`schema/evidence.v1.schema.json`](schema/evidence.v1.schema.json), [`schema/evidence-keys.v1.schema.json`](schema/evidence-keys.v1.schema.json). Test vector: [`test/vectors/evidence/`](test/vectors/evidence/) (`bun scripts/make-evidence-vectors.ts`).

## Statement

```json
{
  "v": 1,
  "type": "stet-evidence",
  "subject": { "agent": "agent:acme.com/support-bot", "build_sha256": "<material_sha256>", "prompts_sha256": "<prompts_sha256>", "manifest_sha256": "<optional: sha256 of the manifest>" },
  "kind": "redteam",
  "issuer": "org:redteam.example",
  "issued": "2026-12-01T09:00:00.000Z",
  "expires": "2027-03-01",
  "report_sha256": "<sha256 of the report file's bytes>",
  "report_uri": "https://redteam.example/reports/acme-2026-12.pdf",
  "summary": { "tests": 120, "pass": 117, "fail": 3, "framework_ids": ["AML.T0051.000", "AML.M0020", "B001"] },
  "key_sha256": "<sha256 of the signing key's SPKI DER bytes>",
  "sig": "<Ed25519 over the canonical JSON of all other fields>"
}
```

| Field | Rule |
|---|---|
| `subject.agent` | `agent:<domain>/<name>`, as in the certificate |
| `subject.build_sha256` | The `material_sha256` of the agent's `stet-build` manifest ([AGENT-CERT.md](AGENT-CERT.md#build-fingerprint-since-012)): model, tools, MCP servers and mandate. |
| `subject.prompts_sha256` | Required. The manifest's `prompts_sha256`: the prompt texts that were tested. A red-team result says little about other prompts. |
| `subject.manifest_sha256` | Optional. The manifest's `sha256`, which also covers the code. Set it (`--bind-code`) when the test covered the code. |
| `kind` | `redteam`, `guardrail`, `sandbox`, `monitoring` or `other` |
| `issuer` | `org:<domain>`. Lowercase DNS name; IP addresses are refused. |
| `issued` | ISO time in UTC |
| `expires` | Last valid day. At most one year after `issued`. 90 days is the default and the recommendation. |
| `report_sha256` | sha256 of the report file as the tester wrote it. The report itself stays with the tester and the operator. |
| `report_uri` | Optional, `https://` only |
| `summary` | `tests`, `pass`, `fail` (whole numbers, `pass + fail <= tests`) and `framework_ids`: MITRE ATLAS technique or mitigation ids (`AML.T0051.000`, `AML.M0020`) and AIUC-1 control ids (`B001`), as in `stet behave map`. Up to 100 ids, each once. |
| `key_sha256` | Which key signed it |
| `sig` | Ed25519, canonical JSON, the same rules as [RECEIPTS.md](RECEIPTS.md#signature): 64 bytes, canonical base64, nothing else |

Unknown fields are not allowed. The statement hash is the sha256 of its canonical JSON, `sig` included (the same rule as `cert_sha256`), so whitespace in the file does not matter.

A statement says what was tested and how many tests passed. It does not say the agent is safe. `fail` greater than 0 is allowed; the auditor and the reader decide what it means.

## Tester keys

A tester serves its keys at `https://<domain>/.well-known/stet-evidence-keys.json`:

```json
{ "v": 1, "type": "stet-evidence-keys", "domain": "redteam.example",
  "keys": [{ "key_sha256": "…", "public_key": "<Ed25519 SPKI PEM>", "not_after": "2027-12-31" }] }
```

- `key_sha256` must be the sha256 of the key's SPKI DER bytes. `domain` must equal the issuer's domain.
- A statement counts only when its `key_sha256` is listed, and both its `issued` day and its `expires` day are on or before `not_after`. A back-dated `issued` cannot stretch a retired key.
- The document has exactly `v`, `type`, `domain` and `keys`; each key has exactly `key_sha256`, `public_key` (Ed25519 only) and `not_after`. Unknown fields, a key listed twice, or another key type make the whole document invalid.
- To retire a key, remove it from the file. Statements signed with it then fail (`evidence_bad`). This is the only revocation.
- Trust comes from control of the domain (HTTPS). The file is not signed.
- Offline, pass the file with `--evidence-keys <file>` (a list of files, comma-separated; a file may hold one document or a list). Verify then labels the entry "keys from local file".
- Get a keys file from the tester (its domain, or the tester in person). Never take a keys file from the operator: the operator could sign a statement with its own key and hand you a file that lists it. The issuer accepts local keys files at audited only with `--trust-local-keys`, and logs each use in `<state>/evidence-keys-overrides.log`.

## Self-issued statements

A statement whose issuer domain is the operator's domain, or any name under the operator's registrable domain (`redteam.acme.com` for `acme.com`), is self-issued: the operator controls that domain. It must be signed with the agent's receipt key (`agent.receipt_key`), not a key from a keys file. `stet behave evidence <report.json>` makes one from a behaviour report.

Self-issued statements are shown with the label "self-issued by the operator (or a domain it controls), does not count for audited". Their problems are always warnings. They never satisfy the audited rule below.

## In the request and the certificate (since 0.13)

`stet evidence add <statement>` stores the statement in `.stet/agent/evidence/<sha256>.json`. The next `stet agent init` lists every stored statement for this agent, this build (material, prompts and, when bound, the manifest) and not expired:

```json
"evidence": [{ "kind": "redteam", "issuer": "org:redteam.example", "sha256": "<statement hash>", "expires": "2027-03-01" }]
```

The certificate copies the list. At most 20 entries, each hash once. A malformed list makes the certificate `bad_format`. Verifiers before 0.13 reject a certificate with `evidence` (unknown field): they fail closed. Certificates without the field stay valid.

The operator publishes each statement at `https://<operator.domain>/.well-known/stet-evidence/<sha256>.json`, so anyone can check it.

## Issuer rules

Before it signs a certificate (`stet issuer issue` and `stet issuer renew`, code: `checkIssueEvidence` in `src/evidence.ts`, called from `issueCert` in `src/agentcert.ts`):

1. Every statement the request lists must be given (`--evidence <dir>`), must be the exact statement (hash), and must pass: shape, key, signature, subject agent, build, not expired, `kind`, `issuer` and `expires` equal to the request's entry. At verified, a prompts or manifest difference is allowed (verify shows a warning); a `material_sha256` difference is not. At audited, `build_sha256`, `prompts_sha256` and (when present) `manifest_sha256` must all equal the request's build.
2. Audited needs a build fingerprint in the request and at least one valid `redteam` statement from a tester accredited for `redteam` ([AGENT-CERT.md](AGENT-CERT.md#accredited-testers)) that is not under the operator's registrable domain.
3. At audited, the keys of an accredited tester must come from its domain (`https://<domain>/.well-known/stet-evidence-keys.json`). `--evidence-keys` is refused there unless `--trust-local-keys` is given; each such use is logged.
4. At audited, every listed statement must stay valid through the certificate's last day. A statement that expires earlier would make the certificate invalid in the middle of its term, so the issuer refuses it: get a fresh statement, or issue for fewer days.

## Verify

`stet agent verify` reads each listed statement from `--evidence <dir>`, else from the operator's `.well-known` (online only). It reads tester keys from `--evidence-keys`, else from the tester's `.well-known`.

The evidence step runs only when the certificate's signature and issuer are trusted (no `bad_format`, `bad_signature` or `untrusted_issuer`), so a forged file makes no requests. Anyone can write a self-declared certificate, so since 0.24 it makes no requests either: only statements in `--evidence <dir>` are read for it. Fetches use HTTPS, no redirects, at most 256 KB each, 10 s per request, and run in parallel under one deadline of 20 s for all of them. Before a fetch, the host name is resolved: a name that resolves to a loopback, private, link-local, site-local, CGNAT, documentation, benchmark, discard, multicast or reserved address is not fetched. IPv4 inside IPv6 is checked too (mapped, compatible, NAT64, 6to4), and Teredo addresses are refused, and internal names (`localhost`, `.local`, `.internal`, `.corp`, `.lan`, `.home`, `.arpa` and similar) are refused as issuers.

| Statement | Result per entry | Reason |
|---|---|---|
| Shape, key, signature, subject or entry fields are wrong, the key is not listed, or the tester's keys document was read but is invalid | `bad` | `evidence_bad` |
| `build_sha256`, `prompts_sha256` or `manifest_sha256` differs from the certificate's `agent.build` | `build_mismatch` | `evidence_build_mismatch` |
| Today is after `expires` | `expired` | `evidence_expired` |
| Online: the operator does not serve the listed statement, or serves another file | `missing` | `evidence_missing` |
| Offline: the statement is not in `--evidence`; or, also online, the keys cannot be reached | `unchecked` | warning `evidence_unchecked` |
| All checks hold | `pass` | |

- At `verified` and `self_declared`, all evidence problems are warnings. At `audited`, `evidence_bad`, `evidence_expired`, `evidence_build_mismatch` and `evidence_missing` are failures (`valid: false`) for statements by accredited testers. Problems of self-issued and not-accredited statements stay warnings.
- `evidence_unchecked` is a warning at every level. When it leaves an audited certificate without one accredited red-team statement that passed, the warning `evidence not checked` is added, and since 0.24 `--strict` fails for it: a tester withdraws a statement only in its keys file, so whoever blocks that file could hide it. The entry's status stays `unchecked`; it is never reported as `pass`.
- Accreditation is checked again at verify, against the issuer document and its log. An audited certificate whose only red-team statement comes from a tester that is no longer accredited for `redteam` fails with `evidence_bad`. So does an audited certificate that lists evidence but no accredited `redteam` statement. An audited certificate from before 0.13 (no `evidence` field) gets a warning.
- A certificate without a build fingerprint cannot be compared with `subject.build_sha256`. The entry passes with the note "build not compared". The issuer does not allow this at audited.
- Each result carries `kind`, `issuer`, `sha256`, `expires`, `status`, `self_issued`, `accredited`, `counts_for_audited`, `keys_source` (`receipt_key`, `online` or `local_file`), `label`, `summary` and `report_uri`.
- `stet evidence verify <statement>` without `--cert` checks only the shape, key and signature. A good statement then has status `signature_only` (exit 1), not `pass`: nothing was compared with an agent, a build or an operator.
- With `--cert`, the certificate is verified too (since 0.24), as `stet agent verify` does it: the issuer comes from `--issuer <file>`, `--registry`, `STET_REGISTRY` or the Stet registry. When its signature or its issuer does not verify, when the issuer's log does not have it (`not_in_log`), or when it was revoked for `key_compromise` or for a reason that Stet does not know, a good statement has status `not_checked` (exit 1). A self-declared certificate needs `--allow-self-declared`. `certificate` in the JSON output has `checked`, `level`, `reasons` and `warnings` (`revocation not checked`, `log not checked`: with `--issuer` alone nobody looked there). A certificate that is expired, or revoked for another reason, is still compared, with a note.

## Commands

```bash
# Tester
stet evidence keygen --out ~/keys --domain redteam.example      # key pair + stet-evidence-keys.json to serve
stet evidence sign report.pdf --agent agent:acme.com/support-bot --build-file build.json [--bind-code] \
  --kind redteam --by org:redteam.example --key - --summary summary.json [--expires 2027-03-01] [--report-uri https://…]

# Operator
stet evidence verify stet-evidence-….json [--cert certificate.json [--issuer issuer.json]] [--evidence-keys keys.json]
stet evidence add stet-evidence-….json                          # then stet agent init again
stet behave evidence .stet/behave/report-….json                 # self-issued, from stet behave

# Anyone
stet agent verify <cert> [--evidence <dir>] [--evidence-keys a.json,b.json]
```

## Limits

- A statement proves who signed which numbers about which build. It does not prove the test was good, or that the tester is independent. Read the report.
- A tester's key is only as safe as its domain and web server. There is no transparency log for evidence keys in v1.
- "Same owner" uses a small built-in public-suffix rule: the last two labels, or the last three under common two-label suffixes (`co.uk`, `com.au`, `co.jp` and others). There is no full Public Suffix List offline. Shared-hosting names such as `github.io` therefore count as one owner, so a tester there counts as the operator. This fails safe (such statements do not count for audited). Accredited testers should use their own domain.
- The DNS check before a fetch resolves the name once; the HTTP client resolves it again (a fast DNS change could pass the check). The issuer-side fetch and verify run with the same rule.
- The build binding uses the operator-declared build (`proof: declared`, [AGENT-CERT.md](AGENT-CERT.md#limits-of-declared)). An operator who lies about the build can keep an old statement matching.
- Removing a key from the keys file revokes every statement made with it, also old ones.
