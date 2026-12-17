# Edge demo: from a Web Bot Auth keyid to the agent's mandate

An agent signs its HTTP requests with [Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/) (RFC 9421). The signature tells a site **who sent** the request. With one lookup in the Stet registry, the edge also learns **who runs the agent, what it may do, and that the certificate was not revoked**, and passes that to the origin as headers.

```bash
bun install
bun examples/edge-demo/demo.ts          # about 40 s, everything local, thrown away at the end
```

What the demo shows:

1. The refund bot of Acme sends a signed request. The edge checks the signature (Cloudflare's `web-bot-auth` library), looks up `wba:<keyid>` in a local test registry, and the shop gets `Stet-Agent: agent:acme.com/refund-bot`, `Stet-Operator: Acme Inc. (acme.com)` and `Stet-Mandate: issue_refund<=50.00 USD; read_order; approval over 40.00 USD`.
2. A request signed by a key without a Stet certificate reaches the shop as `Stet-Status: none`.
3. Acme revokes the certificate. After the cache time (5 s in the demo, 300 s by default) the next request gets 403.

Use it in your own edge: `stetEdge({ stet: { registry }, origin })` in [`edge.ts`](edge.ts) returns a `fetch(Request) => Response` handler. The policy (what is passed, what is blocked) is written at the top of the file; change it for your site. Details and limits: [AGENT-CERT.md, Lookup by keyid at the edge](../../AGENT-CERT.md#lookup-by-keyid-at-the-edge-since-022).

The demo uses a throwaway issuer and a registry on localhost. It never writes to the public registry stet.vantar.xyz.
