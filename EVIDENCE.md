# Stet evidence v1

Stet Standard. (c) Vantar Group LLC. You may implement this format. "Stet" and "Stet Certified" are trademarks of Vantar Group LLC. See [TRADEMARKS.md](TRADEMARKS.md).

A Stet certificate says which checks passed. Other companies test agents too: red-team firms, guardrail and sandbox vendors, monitoring services. A `stet-evidence` statement lets such a tester sign what it tested, for which agent build, and with what result, with its own key. The certificate lists the statements by hash. The issuer and `stet agent verify` check each one against the key the tester publishes on its own domain.

Status: draft v1 (stet 0.13). Schemas: [`schema/evidence.v1.schema.json`](schema/evidence.v1.schema.json), [`schema/evidence-keys.v1.schema.json`](schema/evidence-keys.v1.schema.json). Test vector: [`test/vectors/evidence/`](test/vectors/evidence/) (`bun scripts/make-evidence-vectors.ts`).

## Statement

```json
{
  "v": 1,
  "type": "stet-evidence",
  "subject": { "agent": "agent:acme.com/support-bot", "build_sha256": "<material_sha256 of the agent's build>" },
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
| `subject.build_sha256` | The `material_sha256` of the agent's `stet-build` manifest ([AGENT-CERT.md](AGENT-CERT.md#build-fingerprint-since-012)): model, tools, MCP servers and mandate. A prompt-only or code-only change keeps the statement valid. |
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
- A statement counts only when its `key_sha256` is listed and its `issued` day is not after `not_after`.
- To retire a key, remove it from the file. Statements signed with it then fail (`evidence_bad`). This is the only revocation.
- Trust comes from control of the domain (HTTPS). The file is not signed.
- Offline, pass the file with `--evidence-keys <file>` (a list of files, comma-separated; a file may hold one document or a list).

## Self-issued statements

A statement whose issuer is the operator's own domain (`org:<operator.domain>`) is self-issued. It must be signed with the agent's receipt key (`agent.receipt_key`), not a key from a keys file. `stet behave evidence <report.json>` makes one from a behaviour report.

Self-issued statements are shown with the label "self-issued by the operator, does not count for audited". Their problems are always warnings. They never satisfy the audited rule below.

## In the request and the certificate (since 0.13)

`stet evidence add <statement>` stores the statement in `.stet/agent/evidence/<sha256>.json`. The next `stet agent init` lists every stored statement for this agent, this build and not expired:

```json
"evidence": [{ "kind": "redteam", "issuer": "org:redteam.example", "sha256": "<statement hash>", "expires": "2027-03-01" }]
```

The certificate copies the list. At most 20 entries, each hash once. A malformed list makes the certificate `bad_format`. Verifiers before 0.13 reject a certificate with `evidence` (unknown field): they fail closed. Certificates without the field stay valid.

The operator publishes each statement at `https://<operator.domain>/.well-known/stet-evidence/<sha256>.json`, so anyone can check it.

## Issuer rules

Before it signs a certificate (`stet issuer issue` and `stet issuer renew`, code: `checkIssueEvidence` in `src/evidence.ts`, called from `issueCert` in `src/agentcert.ts`):

1. Every statement the request lists must be given (`--evidence <dir>`), must be the exact statement (hash), and must pass: shape, key, signature, subject agent, build (`material_sha256` of the request's build), not expired, `kind`, `issuer` and `expires` equal to the request's entry. The testers' keys come from `--evidence-keys` or from their domains (not with `--offline`).
2. Audited needs a build fingerprint in the request and at least one valid `redteam` statement from a tester (an issuer domain other than the operator's) for that build.
3. At audited, every listed statement must stay valid through the certificate's last day. A statement that expires earlier would make the certificate invalid in the middle of its term, so the issuer refuses it: get a fresh statement, or issue for fewer days.

## Verify

`stet agent verify` reads each listed statement from `--evidence <dir>`, else from the operator's `.well-known` (online only). It reads tester keys from `--evidence-keys`, else from the tester's `.well-known`. Fetches use HTTPS, no redirects, 10 s timeout, at most 256 KB.

| Statement | Result per entry | Reason |
|---|---|---|
| Shape, key, signature, subject or entry fields are wrong, or the key is not listed | `bad` | `evidence_bad` |
| `subject.build_sha256` is not the certificate's `agent.build.material_sha256` | `build_mismatch` | `evidence_build_mismatch` |
| Today is after `expires` | `expired` | `evidence_expired` |
| The statement or the keys cannot be read | `unchecked` | warning `evidence_unchecked` |
| All checks hold | `pass` | |

- At `verified` and `self_declared`, `evidence_bad`, `evidence_expired` and `evidence_build_mismatch` are warnings. At `audited` they are failures (`valid: false`), except for self-issued statements.
- `evidence_unchecked` is a warning at every level. The entry's status stays `unchecked`; it is never reported as `pass`.
- An audited certificate that lists evidence but no tester's `redteam` statement fails with `evidence_bad`. An audited certificate from before 0.13 (no `evidence` field) gets a warning.
- A certificate without a build fingerprint cannot be compared with `subject.build_sha256`. The entry passes with the note "build not compared". The issuer does not allow this at audited.
- Each result carries `kind`, `issuer`, `sha256`, `expires`, `status`, `self_issued`, `label`, `summary` and `report_uri`.

## Commands

```bash
# Tester
stet evidence keygen --out ~/keys --domain redteam.example      # key pair + stet-evidence-keys.json to serve
stet evidence sign report.pdf --agent agent:acme.com/support-bot --build <material sha256> \
  --kind redteam --by org:redteam.example --key - --summary summary.json [--expires 2027-03-01] [--report-uri https://…]

# Operator
stet evidence verify stet-evidence-….json [--cert certificate.json] [--evidence-keys keys.json]
stet evidence add stet-evidence-….json                          # then stet agent init again
stet behave evidence .stet/behave/report-….json                 # self-issued, from stet behave

# Anyone
stet agent verify <cert> [--evidence <dir>] [--evidence-keys a.json,b.json]
```

## Limits

- A statement proves who signed which numbers about which build. It does not prove the test was good, or that the tester is independent. Read the report.
- A tester's key is only as safe as its domain and web server. There is no transparency log for evidence keys in v1.
- The build binding uses the operator-declared build (`proof: declared`, [AGENT-CERT.md](AGENT-CERT.md#limits-of-declared)). An operator who lies about the build can keep an old statement matching.
- Removing a key from the keys file revokes every statement made with it, also old ones.
