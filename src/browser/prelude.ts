// Runs before any other module of the web verifier bundle (first import of verify.ts).
// Stet code uses the Node globals Buffer and process.env; the browser has neither.
import { Buffer } from "buffer";

const g = globalThis as unknown as { Buffer?: unknown; process?: { env: Record<string, string | undefined> } };
if (!g.Buffer) g.Buffer = Buffer;
// The build replaces every process.env read with {} (scripts/build-web-verifier.ts), so page globals cannot
// set STET_TODAY, STET_TEST or STET_TRUST_ROOTS. This object only keeps a bare `process` reference from failing.
if (!g.process) g.process = { env: {} };
