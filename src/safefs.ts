// File access inside a fact folder that others can write too (a teammate, a script, an agent, a merged commit).
// A symbolic link below the folder could send a write to any file of the person who runs Stet, so it is refused.
// The folder itself, or a folder above it, may be a link (macOS /tmp, a synced folder).
// Node and Bun have no openat(): a folder on the way can still be swapped between two system calls. So every open
// file is compared with its path again before data is read or written (SECURITY.md names what remains).
import { randomBytes } from "node:crypto";
import { closeSync, constants, fchmodSync, fchownSync, fstatSync, fsyncSync, ftruncateSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, unlinkSync, writeSync, linkSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

export class LinkRefused extends Error {}
/** The file at the path was replaced while Stet used it, but not by a link: an editor or another Stet process saved it. */
export class FileReplaced extends LinkRefused {}

const RETRY_MS = 1000;
let until = 0; // when the running outermost again() gives up; 0 when none runs (fn is synchronous, so there is only one)

/**
 * Run `fn` again when the file was replaced in between, for about one second, with short waits from the sixth try on:
 * other processes may save the same file all the time. A retry inside a retry shares the second of the outer one.
 */
export function again<T>(fn: () => T): T {
  const outer = until === 0;
  if (outer) until = performance.now() + RETRY_MS;
  try {
    for (let i = 0; ; i++) {
      try {
        return fn();
      } catch (e) {
        // On a slow disk the first try alone can take the second: the outer one always gets three.
        if (!(e instanceof FileReplaced) || (performance.now() >= until && !(outer && i < 2))) throw e;
      }
      if (i >= 5) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1 + Math.random() * 9);
    }
  } finally {
    if (outer) until = 0;
  }
}

// Windows has neither flag: there only the comparison after the open counts. O_NONBLOCK: a named pipe must not hang Stet.
const NOFOLLOW = (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

const isOutside = (rel: string) => rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);

/** The first part of `path` below `base` that is a symbolic link, if any. Missing parts are fine. Throws when `path` is outside `base`. */
export function linkOnWay(base: string, path: string): string | undefined {
  let cur = resolve(base);
  const rel = relative(cur, resolve(path));
  if (isOutside(rel)) throw new LinkRefused(`${path} is outside ${base}: refusing to use it`);
  for (const part of rel ? rel.split(sep) : []) {
    cur = join(cur, part);
    const st = lstatSync(cur, { throwIfNoEntry: false });
    if (!st) return undefined;
    if (st.isSymbolicLink()) return cur;
  }
  return undefined;
}

/** Throws when `path` is outside `base`, or when a part of it below `base` is a symbolic link. */
export function refuseLinks(base: string, path: string): void {
  const link = linkOnWay(base, path);
  if (link !== undefined) throw new LinkRefused(`${link} is a symbolic link: Stet does not use links here, they can lead out of the folder. Check who made it, then remove it`);
}

/** mkdir -p for a folder in `base`, never through a link. */
export function makeDir(base: string, dir: string, mode?: number): void {
  refuseLinks(base, dir);
  mkdirSync(dir, { recursive: true, mode });
}

/** Throws unless the open file is the regular file at `path`, with no link on the way. */
function sameFile(base: string, path: string, fd: number): void {
  const st = fstatSync(fd);
  refuseLinks(base, path);
  if (!st.isFile()) throw new LinkRefused(`${path} is not a regular file: refusing to use it`);
  const now = lstatSync(path, { throwIfNoEntry: false });
  if (now?.ino !== st.ino || now.dev !== st.dev) throw new FileReplaced(`${path} changed while Stet used it: try again`);
}

/** Open a regular file in `base`. The open file is the one at `path`, with no link on the way, or this throws. */
export const openInside = (base: string, path: string, flags: number, mode?: number): number => again(() => openOnce(base, path, flags, mode));

function openOnce(base: string, path: string, flags: number, mode = 0o666): number {
  if (flags & constants.O_CREAT) refuseLinks(base, path); // before anything is made; else the check on the open file is enough
  let fd: number;
  try {
    fd = openSync(path, flags | NOFOLLOW, mode);
  } catch (e) {
    refuseLinks(base, path); // says which part is the link
    if ((e as NodeJS.ErrnoException).code === "ELOOP") throw new FileReplaced(`${path} was a symbolic link when Stet opened it: refusing to use it`);
    throw e;
  }
  try {
    sameFile(base, path, fd);
    return fd;
  } catch (e) {
    closeSync(fd);
    throw e;
  }
}

/** Open, run `fn` with the open file, close. */
export function withFile<T>(base: string, path: string, flags: number, fn: (fd: number) => T, mode?: number): T {
  const fd = openInside(base, path, flags, mode);
  try {
    return fn(fd);
  } finally {
    closeSync(fd);
  }
}

export const readInside = (base: string, path: string): Buffer => withFile(base, path, constants.O_RDONLY, (fd) => readFileSync(fd));

/**
 * Read a key file, `<root>/.stet/keys/<name>`. It may be a link only when it stays inside that keys folder (a mounted
 * secret: private.pem -> ..data/private.pem). A link to anywhere else could make Stet sign with another folder's key.
 */
export function readKey(file: string): string {
  const keys = dirname(resolve(file));
  const root = resolve(keys, "..", "..");
  refuseLinks(root, keys);
  const real = realpathSync(file);
  if (isOutside(relative(realpathSync(keys), real))) throw new LinkRefused(`${file} is a symbolic link that leads out of ${keys}: Stet does not use a key from another place. Put ${basename(file)} into the keys folder`);
  return readInside(realpathSync(root), real).toString("utf8");
}

/** Write a whole file in `base`; missing folders are made. `exclusive`: fail when the file exists (also for a dangling link). */
export function writeInside(base: string, path: string, data: string | Uint8Array, o: { mode?: number; exclusive?: boolean } = {}): void {
  makeDir(base, dirname(path));
  again(() => {
    try {
      return withFile(base, path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, (fd) => writeAll(fd, data), o.mode);
    } catch (e) {
      if (o.exclusive || (e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
    withFile(base, path, constants.O_WRONLY, (fd) => replaceFile(base, path, fd, data));
  });
}

/** writeInside for a file that is not there yet, so that a reader sees all of it or nothing: a new file next to it, then a rename. */
export function writeNew(base: string, path: string, data: string | Uint8Array): void {
  makeDir(base, dirname(path));
  if (lstatSync(path, { throwIfNoEntry: false })) return writeInside(base, path, data);
  const tmp = tmpBeside(path);
  try {
    withFile(base, tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, (fd) => {
      writeAll(fd, data);
      fsyncSync(fd);
    });
    refuseLinks(base, path);
    renameSync(tmp, path);
  } catch (e) {
    try {
      unlinkSync(tmp);
    } catch {}
    if (!NO_RENAME.has((e as NodeJS.ErrnoException).code ?? "")) throw e;
    writeInside(base, path, data);
  }
}

/**
 * Since 0.28: make a secret that must stay the same for all processes. The first one wins (EEXIST for the others), and no
 * crash leaves an empty file: it is written next to its place and linked there in one step.
 */
export function writeOnce(base: string, path: string, data: string | Uint8Array): void {
  makeDir(base, dirname(path));
  const tmp = tmpBeside(path);
  try {
    withFile(base, tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, (fd) => {
      writeAll(fd, data);
      fsyncSync(fd);
    }, 0o600);
    refuseLinks(base, path);
    linkSync(tmp, path);
  } catch (e) {
    if (!NO_LINK.has((e as NodeJS.ErrnoException).code ?? "")) throw e;
    writeInside(base, path, data, { mode: 0o600, exclusive: true }); // a file system without hard links
  } finally {
    try {
      unlinkSync(tmp);
    } catch {}
  }
}
const NO_LINK = new Set(["EPERM", "ENOTSUP", "EOPNOTSUPP", "ENOSYS", "EMLINK"]);

/** writeInside for a file that only this user may read, also when an older version made it for everyone. */
export function writeSecret(base: string, path: string, data: string | Uint8Array): void {
  try {
    withFile(base, path, constants.O_RDONLY, (fd) => fchmodSync(fd, 0o600));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
  }
  writeInside(base, path, data, { mode: 0o600 });
}

/** Size and times of an open file: they differ after an edit in place. */
export function fileStamp(fd: number): string {
  const s = fstatSync(fd, { bigint: true });
  return `${s.size} ${s.mtimeNs} ${s.ctimeNs}`;
}

const tmpBeside = (path: string) => join(dirname(path), `.stet-tmp-${randomBytes(12).toString("hex")}`); // no .md: scan() never sees it

// A rename is not possible here: no permission to make a file in the folder, a file of another user in a folder with
// the sticky bit, a file that is a mount point itself (a container), or (Windows) a file that somebody has open.
const NO_RENAME = new Set(["EACCES", "EPERM", "EBUSY"]);

/**
 * Give the open file at `path` new content: a new file next to it, then a rename, so a reader, a crash or a full disk
 * never leaves a mix of old and new. The mode stays; the owner and group stay when this user may set them. Only when
 * a rename is not possible the file is written in place (then a reader at that moment can see a mix).
 * `seen`: fileStamp() from before the file was read. An edit since then is not overwritten (FileReplaced);
 * only one that starts during the rename itself is not seen.
 */
export function replaceFile(base: string, path: string, fd: number, data: string | Uint8Array, seen = fileStamp(fd)): void {
  const unchanged = () => {
    sameFile(base, path, fd); // still the file that was read, and no link
    if (fileStamp(fd) !== seen) throw new FileReplaced(`${path} changed while Stet used it: try again`);
  };
  const st = fstatSync(fd);
  const tmp = tmpBeside(path);
  try {
    withFile(base, tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, (out) => {
      writeAll(out, data);
      const own = fstatSync(out);
      if (own.uid !== st.uid || own.gid !== st.gid) {
        for (const uid of [st.uid, own.uid]) {
          try {
            fchownSync(out, uid, st.gid);
            break;
          } catch {}
        }
      }
      fchmodSync(out, st.mode & 0o777);
      fsyncSync(out);
    }, 0o600);
    unchanged();
    renameSync(tmp, path);
  } catch (e) {
    try {
      unlinkSync(tmp);
    } catch {}
    if (!NO_RENAME.has((e as NodeJS.ErrnoException).code ?? "")) throw e;
    unchanged();
    rewrite(fd, data);
  }
}

/** Append to a file in `base`; a missing file or folder is made. */
export function appendInside(base: string, path: string, data: string): void {
  makeDir(base, dirname(path));
  withFile(base, path, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT, (fd) => writeAll(fd, data));
}

/** Write at the file position (for a file opened with O_APPEND: at its end). */
export function writeAll(fd: number, data: string | Uint8Array): void {
  const buf = typeof data === "string" ? Buffer.from(data) : data;
  for (let n = 0; n < buf.length; ) n += writeSync(fd, buf, n, buf.length - n);
}

/**
 * Replace the whole content of an open file in place (only for replaceFile). The part behind the old end is written first: when the disk is full, that
 * fails before any old byte changed, and the file gets its old length back.
 */
function rewrite(fd: number, data: string | Uint8Array): void {
  const buf = typeof data === "string" ? Buffer.from(data) : data;
  const old = fstatSync(fd).size;
  const put = (from: number, to: number) => {
    for (let n = from; n < to; ) n += writeSync(fd, buf, n, to - n, n);
  };
  try {
    put(old, buf.length);
  } catch (e) {
    ftruncateSync(fd, old);
    throw e;
  }
  put(0, Math.min(old, buf.length));
  ftruncateSync(fd, buf.length);
}
