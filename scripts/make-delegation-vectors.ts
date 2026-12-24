// Regenerates test/vectors/delegation (DELEGATION.md; draft, not in any release) with a TEST root. Never the real Stet
// root, never real issuer state. A separate set, so every older vector stays byte for byte as it is. Private keys live
// in memory and in a temp folder that is deleted at the end; only public keys are written.
// Each chain file is a `stet-delegation-chain`; manifest.json says at which time to check it and what must come out.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRequest, certSha, issueIntoState, type AgentCert, type Check } from "../src/agentcert";
import { CHAIN_TYPE, DelegationError, linkSha, signLink, verifiedRoot, verifyChain, type DelegationLink, type Grant, type LinkInput } from "../src/delegation";
import { delegate, refreshRevocations, statePaths, type IssuerDoc, type RevocationList } from "../src/issuer";
import { generateEd25519, generateP256, keyFingerprint, privateKeyFromPem, sealWith, type SigningKey } from "../src/keys";
import { signMandate } from "../src/mandatesig";
import { addPerson } from "../src/people";
import { folderPrivateKey, writeReceipt } from "../src/receipts";

process.env.STET_TEST = "1";
process.env.STET_TODAY = "2026-12-01";
const out = join(import.meta.dir, "..", "test", "vectors", "delegation");
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
const tmp = mkdtempSync(join(tmpdir(), "stet-delegation-vec-"));
process.env.STET_STATE_DIR = join(tmp, "stet-state"); // pins of the operator folder, not the user's
const opRoot = join(tmp, "operator");
const state = join(tmp, "state");
mkdirSync(opRoot);

// ---------- the root: a real certificate from a test issuer ----------

const root = generateEd25519();
const issuing = generateEd25519();
const jane = generateEd25519();
const gateway = generateEd25519();
const AGENT = "agent:acme.example/buyer";

const mandate = {
  v: 1,
  type: "stet-mandate",
  agent: AGENT,
  actions: ["search", "refund", "send_email", "fetch_url", "export_data"],
  limits: [{ action: "refund", max_per_action: "50.00", max_per_day: "100.00", currency: "USD" }],
  human_approval_over: "25.00 USD",
  arg_rules: {
    send_email: { to: { email_domain: ["acme.example", "*.acme.example"] }, subject: { max_length: 80, optional: true } },
    fetch_url: { url: { url_host: ["*.acme.example", "status.partner.example:8443"], on_fail: "ask" } },
  },
  expires: "2027-12-01",
  signed_by: "person:jane@acme.example",
};
// The opt-in. PR 2 moves it into the mandate (field `delegation`) and the certificate summary; until then it is a
// separate input of the check, and these vectors will be made again.
const policy = { max_depth: 3, max_ttl: "24h", actions: ["search", "refund", "send_email", "fetch_url"] };

const mandateFile = join(opRoot, "mandate.json");
writeFileSync(mandateFile, JSON.stringify(mandate, null, 2) + "\n");
writeReceipt(opRoot, { kind: "read", agent: AGENT, tool: "get", facts: [] }); // creates the folder key
addPerson(opRoot, "person:jane@acme.example", jane.publicPem);
signMandate(opRoot, mandateFile, "person:jane@acme.example", privateKeyFromPem(jane.privatePem), new Date("2026-11-30T08:00:00Z"));
const req = buildRequest(opRoot, { id: AGENT, operator: "Acme Example Inc.", domain: "acme.example", mandateFile, responsible: "person:jane@acme.example", gatewayKey: gateway.publicPem }, "2026-11-30T09:00:00.000Z");
const issuingKey = privateKeyFromPem(issuing.privatePem);
delegate(state, privateKeyFromPem(root.privatePem), { publicPem: issuing.publicPem, role: "issuing", keyId: "test-issuing-1", validFrom: "2026-01-01", validUntil: "2027-12-31", name: "TEST issuer, not Stet", ts: "2026-11-01T00:00:00.000Z" });
const checks = ["entity", "responsible_person", "domain", "key_possession", "mandate_signed", "receipts_chain"].map((id) => ({ id, result: "pass" as const, on: "2026-11-30", by: "auditor:stet" }) as Check);
checks.find((c) => c.id === "mandate_signed")!.key_sha256 = keyFingerprint(jane.publicPem);
const cert = issueIntoState(state, req, { mandate: readFileSync(mandateFile), level: "verified", checks, priv: issuingKey, issued: "2026-12-01T12:00:00.000Z" });
// The issuer signs the revocation list again on the day of the vectors: a chain needs a status that is not stale.
refreshRevocations(state, issuingKey, "2026-12-23T09:00:00.000Z");
// Another certificate of the same agent with the same serial and another hash (what a link sees after a change).
const { sig: _drop, ...certBody } = JSON.parse(JSON.stringify(cert)) as AgentCert;
const otherCert = sealWith(issuingKey, { ...certBody, expires: "2027-02-27" }) as AgentCert;

// ---------- parties ----------

interface Party {
  agent: string;
  pub: string;
  priv: SigningKey;
}
const buyer: Party = { agent: AGENT, pub: req.agent.receipt_key, priv: folderPrivateKey(opRoot) };
const mk = (name: string, alg: "ed25519" | "p256" = "ed25519"): Party => {
  const k = alg === "p256" ? generateP256() : generateEd25519();
  return { agent: `agent:acme.example/${name}`, pub: k.publicPem, priv: privateKeyFromPem(k.privatePem, { allowP256: true }) };
};
// A delegate id is its delegator's id, a dot and one label.
const sub1 = mk("buyer.s1");
const sub2 = mk("buyer.s1.s2", "p256");
const sub3 = mk("buyer.s1.s2.s3");
const gw: Party = { agent: "agent:acme.example/gateway", pub: gateway.publicPem, priv: privateKeyFromPem(gateway.privatePem) };
const foreign: Party = { ...mk("x"), agent: "agent:other.example/buyer.s1" };

// The documents a verifier holds: verifiedRoot runs the certificate check on them itself.
const rootCheck = (c: AgentCert, now: string) => ({
  roots: [root.publicPem],
  issuer: JSON.parse(readFileSync(statePaths(state).issuer, "utf8")) as IssuerDoc,
  revoked: JSON.parse(readFileSync(statePaths(state).revoked, "utf8")) as RevocationList,
  log: readFileSync(statePaths(state).log, "utf8").split("\n").filter(Boolean),
  domainSerials: [c.serial],
  now: new Date(now),
});
const view = verifiedRoot(cert, rootCheck(cert, "2026-12-23T10:01:00Z"), policy);
const audience = keyFingerprint(gateway.publicPem);
const T0 = new Date("2026-12-23T10:00:00Z");
const NOW = "2026-12-23T10:01:00Z";
const HOUR = 3600 * 1000;

const G1: Grant = { actions: ["refund", "send_email"], limits: [{ action: "refund", currency: "USD", max_per_action: "20.00", max_per_day: "40.00" }], human_approval_over: "10.00 USD", arg_rules: { send_email: { to: { email_domain: ["*.acme.example"] }, subject: { max_length: 80, optional: true } } } };
const G2: Grant = { actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_action: "10.00", max_per_day: "20.00" }], human_approval_over: "10.00 USD" };
const G3: Grant = { actions: ["refund"], limits: [{ action: "refund", currency: "USD", max_per_action: "5.00", max_per_day: "5.00" }], human_approval_over: "5.00 USD" };

const sign = (signer: Party, to: Party, parent: DelegationLink | undefined, over: Partial<LinkInput> = {}, now = T0) =>
  signLink(signer.priv, { root: { serial: view.serial, cert_sha256: view.cert_sha256, mandate_sha256: view.mandate_sha256 }, ...(parent ? { parent } : {}), delegatorAgent: signer.agent, delegate: { agent: to.agent, key: to.pub }, audience, ttlMs: HOUR, maxDepth: parent ? parent.max_depth - 1 : 2, grant: G1, ...over }, now);
/** Seal a changed copy by hand, with the primitive the code uses (signLink refuses most broken bodies). */
const reseal = (signer: Party, l: DelegationLink, change: (x: any) => void): DelegationLink => {
  const { sig: _s, ...body } = JSON.parse(JSON.stringify(l)) as DelegationLink;
  change(body);
  return sealWith(signer.priv, body) as DelegationLink;
};

// ---------- files ----------

interface Entry {
  file: string;
  now: string;
  valid: boolean;
  codes: string[]; // the reason codes, sorted; empty when valid
  stage: "parse" | "root" | "verify"; // where a negative vector fails: reading the file, the certificate check, or the chain check
  narrowed?: boolean[];
  note: string;
}
const manifest: Entry[] = [];
const w = (name: string, v: unknown) => writeFileSync(join(out, name), typeof v === "string" ? v : JSON.stringify(v, null, 2) + "\n");
const chainFile = (links: unknown[], rootCert: AgentCert = cert) => ({ v: 1, type: CHAIN_TYPE, root_certificate: rootCert, links });

function add(file: string, links: DelegationLink[], note: string, o: { now?: string; cert?: AgentCert } = {}): void {
  w(file, chainFile(links, o.cert));
  let rootOk: ReturnType<typeof verifiedRoot>;
  try {
    rootOk = verifiedRoot(o.cert ?? cert, rootCheck(o.cert ?? cert, o.now ?? NOW), policy);
  } catch (e) {
    if (!(e instanceof DelegationError)) throw e;
    manifest.push({ file, now: o.now ?? NOW, valid: false, codes: [e.code], stage: "root", note });
    return;
  }
  const r = verifyChain(rootOk, links, { now: new Date(o.now ?? NOW), executorKeySha256: audience });
  manifest.push({ file, now: o.now ?? NOW, valid: r.valid, codes: [...new Set(r.problems.map((p) => p.code))].sort(), stage: "verify", ...(r.valid ? { narrowed: r.links.map((l) => l.narrowed) } : {}), note });
}
function addRaw(file: string, text: string, code: string, note: string): void {
  w(file, text);
  manifest.push({ file, now: NOW, valid: false, codes: [code], stage: "parse", note });
}

const l1 = sign(buyer, sub1, undefined);
const l2 = sign(sub1, sub2, l1, { grant: G2 });
const l3 = sign(sub2, sub3, l2, { grant: G3 });

// positive
add("valid-1-link.json", [l1], "One link: the root agent's receipt key signs, the audience is the gateway key.");
add("valid-3-links.json", [l1, l2, l3], "Three links. The second delegate holds a P-256 key and signs link 3 (ES256, low S).");
add("valid-literals.json", [sign(buyer, sub1, undefined, { grant: { actions: ["send_email", "fetch_url"], human_approval_over: "25.00 USD", arg_rules: { send_email: { to: { one_of: ["ops@acme.example", "bills@mail.acme.example"] }, subject: { max_length: 80, optional: true } }, fetch_url: { url: { url_host: ["*.api.acme.example"], on_fail: "ask" } } } } })], "A one_of child under an email_domain parent (every literal passes the parent's rule), and a wildcard under a wildcard.");
add("valid-equal-grant.json", [l1, sign(sub1, sub2, l1)], "Link 2 hands on the same grant as link 1: allowed (the rule is subset, not strict subset), reported as narrowed false.");
add("valid-ends-with-parent.json", [l1, sign(sub1, sub2, l1, { grant: G2, ttlMs: HOUR })], "Link 2 ends at the same second as link 1: inside the parent's window.");

// negative: reading the file
const text1 = JSON.stringify(chainFile([l1]), null, 2) + "\n";
addRaw("bad-format-duplicate-key.json", text1.replace('"max_depth": 2', '"max_depth": 0,\n      "max_depth": 2'), "delegation_bad_format", "max_depth appears twice in the link. JSON.parse keeps the last one; a strict reader refuses the file.");
addRaw("bad-format-certificate-member.json", JSON.stringify({ v: 1, type: CHAIN_TYPE, certificate: cert, links: [l1] }, null, 2) + "\n", "delegation_bad_format", "The root certificate under the member name `certificate`: an older verifier would read the file as a certificate wrapper and ignore the links.");
addRaw("bad-format-unknown-field.json", JSON.stringify(chainFile([reseal(buyer, l1, (x) => (x.grant.counterparties = "anyone"))]), null, 2) + "\n", "delegation_bad_format", "A grant with `counterparties` (a field a link cannot set), correctly signed.");
addRaw("bad-format-9-decimals.json", JSON.stringify(chainFile([reseal(buyer, l1, (x) => (x.grant.limits[0].max_per_action = "20.123456789"))]), null, 2) + "\n", "delegation_bad_format", "A limit with 9 decimals, correctly signed.");
addRaw("bad-format-unlisted-limit.json", JSON.stringify(chainFile([reseal(buyer, l1, (x) => x.grant.limits.push({ action: "search", currency: "USD", max_per_day: "1.00" }))]), null, 2) + "\n", "delegation_bad_format", "A limit for an action the grant does not list, correctly signed.");
const s4 = mk("buyer.s1.s2.s3.s4");
const l4 = reseal(sub3, l3, (x) => {
  x.parent_sha256 = linkSha(l3);
  x.delegator = { agent: sub3.agent, key_sha256: keyFingerprint(sub3.pub) };
  x.delegate = { agent: s4.agent, key: s4.pub };
});
addRaw("too-long-4-links.json", JSON.stringify(chainFile([l1, l2, l3, l4]), null, 2) + "\n", "delegation_too_long", "Four links: over the limit of 3.");

// negative: the chain check
add("root-invalid-unlogged-certificate.json", [reseal(buyer, l1, (x) => (x.root.cert_sha256 = certSha(otherCert)))], "The file carries a certificate that the issuer signed but that is not in the public log: the certificate check fails, so no chain can hang on it. The link itself is signed for this certificate.", { cert: otherCert });
add("root-mismatch-other-certificate.json", [reseal(buyer, l1, (x) => (x.root.cert_sha256 = certSha(otherCert)))], "The link was made for another certificate with the same serial (root.cert_sha256 differs from the certificate of the file).");
add("broken-chain-reordered.json", [l2, l1, l3], "Links 1 and 2 swapped.");
add("broken-chain-dropped-link.json", [l1, l3], "The middle link is left out.");
add("bad-signature-gateway-key.json", [reseal(gw, l1, () => undefined)], "Link 1 signed by the gateway key. The delegator's agent key (the root's receipt key) must sign.");
add("bad-signature-wrong-delegate.json", [l1, reseal(buyer, l2, () => undefined)], "Link 2 signed by the root agent, not by the delegate key that link 1 names.");
add("key-reuse-gateway-key.json", [reseal(buyer, l1, (x) => (x.delegate.key = gateway.publicPem))], "The delegate key is the root's gateway key.");
add("cross-operator.json", [reseal(buyer, l1, (x) => (x.delegate = { agent: foreign.agent, key: foreign.pub }))], "The delegate id is in another domain than the root operator's.");
const treasury = mk("treasury");
add("delegate-id-other-agent.json", [reseal(buyer, l1, (x) => (x.delegate = { agent: treasury.agent, key: treasury.pub }))], "The delegate is named agent:acme.example/treasury, an id outside the delegator's name space (it could be another certified agent of the operator). A delegate id is the delegator's id, a dot and one label.");
const skip = mk("buyer.s1.x.y");
add("delegate-id-two-labels.json", [l1, reseal(sub1, l2, (x) => (x.delegate = { agent: skip.agent, key: skip.pub }))], "Link 2 names buyer.s1.x.y below buyer.s1: two labels. One link adds exactly one label.");
const sibling = mk("buyer.s9");
add("delegate-id-sibling.json", [l1, reseal(sub1, l2, (x) => (x.delegate = { agent: sibling.agent, key: sibling.pub }))], "Link 2 names buyer.s9, a name below the root agent and not below its own delegator buyer.s1.");
add("audience-other-gateway.json", [sign(buyer, sub1, undefined, { audience: keyFingerprint(sub3.pub) })], "The link names another enforcement key than the root certificate's gateway key.");
add("window-over-24h.json", [reseal(buyer, sign(buyer, sub1, undefined, { ttlMs: 24 * HOUR }), (x) => (x.not_after = "2026-12-24T10:00:01Z"))], "A window of 24 hours and 1 second.");
add("window-1s-past-parent.json", [l1, sign(sub1, sub2, l1, { grant: G2, ttlMs: HOUR + 1000 })], "Link 2 ends 1 second after link 1.");
add("expired.json", [l1], "A valid chain, checked 1 second after not_after: no grace.", { now: "2026-12-23T11:00:01Z" });
add("not-yet-valid.json", [l1], "A valid chain, checked 61 seconds before not_before (60 seconds are allowed).", { now: "2026-12-23T09:58:59Z" });
const shallow = sign(buyer, sub1, undefined, { maxDepth: 1 });
add("depth-equal-to-parent.json", [shallow, reseal(sub1, sign(sub1, sub2, shallow, { grant: G2 }), (x) => (x.max_depth = 1))], "Link 2 keeps max_depth 1, the value of link 1: it must be at most 0.");
add("not-allowed-action.json", [sign(buyer, sub1, undefined, { grant: { actions: ["export_data"], human_approval_over: "25.00 USD" } })], "export_data is in the root mandate but not in the delegation policy's actions.");
add("widened-drops-limit.json", [sign(buyer, sub1, undefined, { grant: { actions: ["refund"], human_approval_over: "10.00 USD" } })], "The child has no limit for refund; the root has one (no limit means no ceiling).");
add("widened-higher-limit.json", [l1, sign(sub1, sub2, l1, { grant: { ...G2, limits: [{ action: "refund", currency: "USD", max_per_action: "20.01", max_per_day: "20.00" }] } })], "Link 2 raises max_per_action from 20.00 to 20.01: inside the root mandate, but over link 1.");
add("widened-ask-under-deny.json", [sign(buyer, sub1, undefined, { grant: { actions: ["send_email"], human_approval_over: "25.00 USD", arg_rules: { send_email: { to: { email_domain: ["acme.example"], on_fail: "ask" }, subject: { max_length: 80, optional: true } } } } })], "The child asks a person where the root denies (on_fail ask under deny).");
add("widened-apex-under-wildcard.json", [l1, sign(sub1, sub2, l1, { grant: { actions: ["send_email"], human_approval_over: "10.00 USD", arg_rules: { send_email: { to: { email_domain: ["acme.example"] }, subject: { max_length: 80, optional: true } } } } })], "acme.example under *.acme.example: a wildcard is subdomains only.");
add("widened-drops-optional-argument.json", [sign(buyer, sub1, undefined, { grant: { actions: ["send_email"], human_approval_over: "25.00 USD", arg_rules: { send_email: { to: { email_domain: ["acme.example"] } } } } })], "The child has no rule for subject, which the root checks when it is passed (optional). An enforcement point may let an argument without a rule pass, so leaving the rule out can widen.");
add("widened-port.json", [sign(buyer, sub1, undefined, { grant: { actions: ["fetch_url"], human_approval_over: "25.00 USD", arg_rules: { fetch_url: { url: { url_host: ["status.partner.example"] } } } } })], "The root allows status.partner.example:8443; the child drops the port (port 443).");
add("widened-action-case.json", [sign(buyer, sub1, undefined, { grant: { actions: ["Refund"], human_approval_over: "25.00 USD" } })], "Refund is not refund: action names are compared as exact strings.");
add("undecidable-rule-kinds.json", [sign(buyer, sub1, undefined, { grant: { actions: ["send_email"], human_approval_over: "25.00 USD", arg_rules: { send_email: { to: { url_host: ["acme.example"] }, subject: { max_length: 80, optional: true } } } } })], "A url_host child under an email_domain parent: the check does not decide it, so it is refused.");

for (const e of manifest) if (e.valid !== e.file.startsWith("valid-") || (!e.valid && e.stage === "verify" && e.codes.length !== 1)) throw new Error(`vector ${e.file} did not come out as planned: ${JSON.stringify(e)}`);

w("root.pub.pem", root.publicPem);
w("issuer.json", readFileSync(statePaths(state).issuer, "utf8"));
w("log.jsonl", readFileSync(statePaths(state).log, "utf8"));
w("revoked-list.json", readFileSync(statePaths(state).revoked, "utf8"));
w("mandate.json", readFileSync(mandateFile, "utf8"));
w("cert.json", cert);
w("gateway.pub.pem", gateway.publicPem);
w("policy.json", policy);
w("manifest.json", { note: "Delegation chain vectors (draft). Check each file at `now` against root_certificate with policy.json and the executor key gateway.pub.pem. TEST root: root.pub.pem.", executor_key_sha256: audience, vectors: manifest });
rmSync(tmp, { recursive: true, force: true });
console.log(`wrote ${out}: ${manifest.length} vectors (${manifest.filter((e) => e.valid).length} valid) for ${cert.serial}`);
