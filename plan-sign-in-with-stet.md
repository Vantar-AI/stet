# Plan: Sign in with Stet

Status: PLAN, no code, PARKED (Malte 10.12.2026). Build when the first app asks to let in only agents above a Stet level. Rope 1 (login code), 2 independent review rounds.

## Why

Apps want to know if they can trust an agent, not only who it is. AgentID (agentid.com, AgentMail) gives agents an OIDC sign-in with an inbox identity and says it "deliberately does not claim that the agent is safe or well-behaved". Stet already has the levels (Self-declared, Verified, Audited, attested). A login button that carries the checked level lets an app set a minimum level.

## What exists today (handshake, no login)

Web Bot Auth (AGENT-CERT.md): the agent signs each HTTP request (RFC 9421); the site looks up the Stet certificate by `keyid` and reads owner, mandate, level, receipts. The registry publishes a Signature Agent Card (OAuth Client ID Metadata Document with `stet_certificate`) per certificate. Apps that can check signatures need nothing more.

## What to build

A small OpenID Connect provider at `https://id.vantar.xyz` (Cloudflare Worker, D1 for codes):

1. Discovery + JWKS (`/.well-known/openid-configuration`, `/jwks.json`), ES256 signing key not exportable (Workers secret or KMS), key rotation by `kid`.
2. Authorization code flow with PKCE S256; dynamic client registration (RFC 7591) so apps self-register.
3. Agent authentication: no password. The agent proves possession of its certificate's Web Bot Auth key (signed request with a server nonce) or its receipt key (signed challenge). Server checks the certificate: valid, not revoked, domain proof.
4. `id_token` claims: `sub` = `agent:<domain>/<name>`, `stet_level`, `stet_attested`, `stet_attested_inference`, `stet_owner` (operator org), `stet_cert_serial`, `stet_cert_expires`, `stet_mandate_sha256`. Short life (10 min), no refresh tokens.
5. App side: `stet_min_level` as an authorization request parameter; the server refuses agents below it. Setup guides for Clerk, Auth0, Supabase, Better Auth (generic OIDC).
6. Revocation: tokens are short; `/userinfo` re-checks the certificate live.
7. Optional: accept an AgentID id_token as owner evidence in `stet agent init`.

## Effort

About 3 to 5 days build + 2 review rounds. Cost: Cloudflare Workers free/paid tier, no new spend expected (check before build).

## Open

- Who may run `id.vantar.xyz`: only Vantar, or any issuer (federated)? Neutrality says any issuer can run one; the token names the issuer.
- Human owner check (AgentID uses World ID): not in v1.
