// A person's key with a password (since 0.25). An agent that runs as the same user can read the file, but it does not
// know the password. SECURITY CODE (rope 1).
// Why not PKCS#8 with a password: Node and OpenSSL derive that key with 2048 rounds of PBKDF2, so whoever copies the
// file can try passwords very fast. Here it is scrypt with 128 MB for each try, then AES-256-GCM.
// The password comes from the terminal only: never from an argument, the environment or stdin, where others can see it.
import { createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, randomBytes, scryptSync } from "node:crypto";
import { spawnSync } from "node:child_process";
import { closeSync, existsSync, openSync, readSync, writeSync } from "node:fs";
import { LOCKED_BEGIN as BEGIN } from "./keys";
import { say, warn } from "./show";

const END = "-----END STET ENCRYPTED PRIVATE KEY-----";
const KDF = { name: "scrypt", N: 131_072, r: 8, p: 1 } as const;
export const MIN_PASSWORD = 12;

export class WrongPassword extends Error {
  constructor() {
    super("wrong password, or the key file is damaged");
  }
}

const derive = (password: string, salt: Buffer) => scryptSync(password.normalize("NFKC"), salt, 32, { N: KDF.N, r: KDF.r, p: KDF.p, maxmem: 256 * 1024 * 1024 });
/** The open part of the file. It is authenticated with the key, so nobody can put another public key beside it. */
const header = (salt: string, public_key: string) => ({ v: 1, type: "stet-locked-key", kdf: { ...KDF, salt }, cipher: "aes-256-gcm", public_key });
const publicOf = (pem: string) => createPublicKey(createPrivateKey(pem)).export({ type: "spki", format: "pem" }).toString();

/** Lock a private key (PKCS#8 PEM). */
export function lockKey(pem: string, password: string): string {
  if ([...password].length < MIN_PASSWORD) throw new Error(`the password must have ${MIN_PASSWORD} characters or more`);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const head = header(salt.toString("base64"), publicOf(pem));
  const c = createCipheriv("aes-256-gcm", derive(password, salt), iv, { authTagLength: 16 });
  c.setAAD(Buffer.from(JSON.stringify(head)));
  const data = Buffer.concat([c.update(pem, "utf8"), c.final()]);
  const doc = { ...head, iv: iv.toString("base64"), data: data.toString("base64"), tag: c.getAuthTag().toString("base64") };
  const b64 = Buffer.from(JSON.stringify(doc)).toString("base64").replace(/.{64}/g, "$&\n").trimEnd();
  return `${BEGIN}\n${b64}\n${END}\n`;
}

function parse(text: string) {
  const bad = () => new Error("this key file with a password is damaged, or a newer Stet wrote it");
  const t = text.trim();
  if (!t.startsWith(BEGIN) || !t.endsWith(END)) throw bad();
  let d: any;
  try {
    d = JSON.parse(Buffer.from(t.slice(BEGIN.length, -END.length).replace(/\s+/g, ""), "base64").toString("utf8"));
  } catch {
    throw bad();
  }
  const bytes = (v: unknown, n?: number): Buffer => {
    const b = typeof v === "string" ? Buffer.from(v, "base64") : undefined;
    if (!b || b.toString("base64") !== v || (n !== undefined && b.length !== n)) throw bad();
    return b;
  };
  // The costs are fixed: a file cannot ask for a cheap derivation, or for one that takes all memory.
  if (!d || typeof d !== "object" || d.v !== 1 || d.type !== "stet-locked-key" || d.cipher !== "aes-256-gcm" || typeof d.public_key !== "string") throw bad();
  if (!d.kdf || d.kdf.name !== KDF.name || d.kdf.N !== KDF.N || d.kdf.r !== KDF.r || d.kdf.p !== KDF.p) throw bad();
  return { salt: bytes(d.kdf.salt, 16), iv: bytes(d.iv, 12), tag: bytes(d.tag, 16), data: bytes(d.data), publicPem: d.public_key as string };
}

/** The public key that the file names. Not proven before unlockKey: use it only to show which key is asked for. */
export const lockedPublicKey = (text: string): string => parse(text).publicPem;

/** The private key (PKCS#8 PEM). Throws WrongPassword when the password does not fit. */
export function unlockKey(text: string, password: string): string {
  const f = parse(text);
  const d = createDecipheriv("aes-256-gcm", derive(password, f.salt), f.iv, { authTagLength: 16 });
  d.setAAD(Buffer.from(JSON.stringify(header(f.salt.toString("base64"), f.publicPem))));
  d.setAuthTag(f.tag);
  try {
    return Buffer.concat([d.update(f.data), d.final()]).toString("utf8");
  } catch {
    throw new WrongPassword();
  }
}

const TTY = "/dev/tty";
const STTY = ["/bin/stty", "/usr/bin/stty"];

/** True when a person can be asked: there is a terminal, and it can hide what is typed. */
export function canAsk(): boolean {
  if (process.platform === "win32" || !STTY.some((p) => existsSync(p))) return false;
  try {
    closeSync(openSync(TTY, "r+"));
    return true;
  } catch {
    return false;
  }
}

/** Ask on the terminal, without showing the answer. Stdin may be a pipe with something else in it. */
export function askPassword(prompt: string): string {
  const stty = STTY.find((p) => existsSync(p));
  if (process.platform === "win32" || !stty) throw new Error("Stet cannot ask for a password on this system: give the open key on stdin (--key -), or sign with --sign-cmd");
  let tty: number;
  try {
    tty = openSync(TTY, "r+");
  } catch {
    throw new Error("this needs a password, and there is no terminal to ask on: a person runs it in a terminal");
  }
  if (!process.stderr.isTTY) {
    closeSync(tty);
    throw new Error("the text of what you sign goes to a file or a program, not to your screen: run the command again without 2>");
  }
  const set = (...args: string[]) => spawnSync(stty, args, { stdio: [tty, "pipe", "ignore"], encoding: "utf8" });
  const before = set("-g");
  try {
    // -isig: Ctrl-C arrives as a character, so the terminal is always put back in order before Stet ends.
    if (before.status !== 0 || set("-echo", "-icanon", "-isig", "min", "1", "time", "0").status !== 0) throw new Error("Stet cannot hide what is typed on this terminal, so it does not ask for the password");
    writeSync(tty, prompt);
    const typed: number[] = [];
    const one = Buffer.alloc(1);
    for (;;) {
      if (readSync(tty, one, 0, 1, null) === 0) throw new Error("cancelled: nothing was signed");
      const c = one[0]!;
      if (c === 3 || c === 4) throw new Error("cancelled: nothing was signed"); // Ctrl-C, Ctrl-D
      if (c === 10 || c === 13) break;
      if (c === 8 || c === 127) {
        while (typed.length && (typed.at(-1)! & 0xc0) === 0x80) typed.pop(); // the last character, also when it has several bytes
        typed.pop();
      } else if (c >= 32 && typed.length < 1024) typed.push(c);
    }
    return Buffer.from(typed).toString("utf8");
  } finally {
    if (before.status === 0) set(before.stdout.trim());
    try {
      writeSync(tty, "\n");
    } catch {}
    closeSync(tty);
  }
}

/** Open a locked key: three tries. `name`: words of Stet, they go to the terminal as they are. */
export function askAndUnlock(text: string, name: string): string {
  parse(text); // damaged: say so before anybody types a password
  for (let left = 2; ; left--) {
    try {
      return unlockKey(text, askPassword(`Password for the key ${name}: `));
    } catch (e) {
      if (!(e instanceof WrongPassword) || left === 0) throw e;
      warn(say`wrong password, try again`);
    }
  }
}

/** A new password, typed twice. */
export function askNewPassword(): string {
  const a = askPassword(`New password for this key (${MIN_PASSWORD} characters or more): `);
  if ([...a].length < MIN_PASSWORD) throw new Error(`the password must have ${MIN_PASSWORD} characters or more: nothing was written`);
  if (askPassword("The same password again: ") !== a) throw new Error("the two passwords are not the same: nothing was written");
  return a;
}
