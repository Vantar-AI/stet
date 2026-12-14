// Runs before any other module of the web verifier bundle (first import of verify.ts).
// Buffer: not global. The build imports src/browser/buffer.ts into each file that uses it (review S-005).
// process: the build replaces every process.env read with {} (scripts/build-web-verifier.ts), so page globals
// cannot set STET_TODAY, STET_TEST or STET_TRUST_ROOTS. This object only keeps a bare `process` reference from failing.
const g = globalThis as unknown as { process?: { env: Record<string, string | undefined> } };
if (!g.process) g.process = { env: {} };
