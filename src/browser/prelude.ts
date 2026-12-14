// Runs before any other module of the web verifier bundle (first import of verify.ts).
// Stet code uses the Node globals Buffer and process.env; the browser has neither.
import { Buffer } from "buffer";

const g = globalThis as unknown as { Buffer?: unknown; process?: { env: Record<string, string | undefined> } };
if (!g.Buffer) g.Buffer = Buffer;
// Empty env: no STET_TRUST_ROOTS, STET_TODAY or STET_REGISTRY, so only the pinned roots and the real date count.
if (!g.process) g.process = { env: {} };
