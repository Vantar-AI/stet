// All test files run in one process: what a file writes to process.env reaches every file after it (G8-003).
import { afterAll } from "bun:test";

/** process.env is as before when this file ends. Every test file that writes to it calls this first. */
export function keepEnv(): void {
  const before = { ...process.env };
  afterAll(() => {
    for (const k of Object.keys(process.env)) if (!(k in before)) delete process.env[k];
    Object.assign(process.env, before);
  });
}
