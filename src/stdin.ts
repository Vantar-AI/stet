// Read all of stdin and wait for it. readFileSync(0) does not wait when process.stdin was opened before: a library in
// the bundle does that, the pipe is then non-blocking, and a key that a password manager gives late ends with EAGAIN.
import { readSync } from "node:fs";

export function readStdin(): Buffer {
  const parts: Buffer[] = [];
  const buf = Buffer.alloc(65_536);
  const clock = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    let n: number;
    try {
      n = readSync(0, buf, 0, buf.length, null);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "EOF") break; // Windows, at the end of a pipe
      if (code !== "EAGAIN") throw e;
      Atomics.wait(clock, 0, 0, 20); // nothing there yet: look again in 20 ms
      continue;
    }
    if (n === 0) break;
    parts.push(Buffer.from(buf.subarray(0, n)));
  }
  buf.fill(0); // it can have held a key
  return Buffer.concat(parts);
}
