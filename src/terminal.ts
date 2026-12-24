// The terminal of the person, past stdout and stderr: what they sign, and the question for a password. An agent that
// starts Stet can make stdout and stderr lead to a file, or to a terminal of its own with a size of its choice.
import { spawnSync } from "node:child_process";
import { closeSync, existsSync, openSync, writeSync } from "node:fs";
import { lay, warn, type Shown } from "./show";

export const TTY = "/dev/tty";
/** The full path: another stty in the PATH has no part in it. Undefined on Windows. */
export const stty = (): string | undefined => (process.platform === "win32" ? undefined : ["/bin/stty", "/usr/bin/stty"].find((p) => existsSync(p)));

/** The width of this terminal, or 80 when it does not say. */
function columnsOf(tty: number): number {
  const cmd = stty();
  const r = cmd ? spawnSync(cmd, ["size"], { stdio: [tty, "pipe", "ignore"], encoding: "utf8" }) : undefined;
  return Number(/^\d+ (\d+)\s*$/.exec(r?.stdout ?? "")?.[1]) || 80;
}

/** What a person is about to sign (since 0.25): on the terminal where the question for the password stands too. Without a terminal: stderr. */
export function tellPerson(x: Shown): void {
  let tty: number;
  try {
    tty = openSync(TTY, "r+");
  } catch {
    return warn(x);
  }
  try {
    const all = Buffer.from(`${lay(x, columnsOf(tty))}\n`);
    for (let at = 0; at < all.length; ) at += writeSync(tty, all, at);
  } finally {
    closeSync(tty);
  }
}
