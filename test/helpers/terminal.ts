// The Node build of Stet on a terminal of its own, with a person who types.
/** The Node build on a terminal of its own. `type`: what the person types, each after the text that Stet shows. */
const PTY = `
import fcntl, json, os, pty, select, struct, sys, termios, time
job = json.load(sys.stdin)
r, w = os.pipe()
size = lambda fd, cols: fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, cols, 0, 0))
other = pty.openpty() if job.get("other") else None
if other: size(other[1], job["other"])
pid, fd = pty.fork()
if pid == 0:
    os.close(w)
    if job.get("cols"): size(0, job["cols"])
    if other: os.dup2(other[1], 1); os.dup2(other[1], 2)
    if job.get("stdin") is not None: os.dup2(r, 0)
    os.chdir(job["cwd"]); os.execvpe(job["cmd"][0], job["cmd"], {**os.environ, **job["env"]})
os.close(r)
if job.get("stdin") is not None: os.write(w, job["stdin"].encode())
os.close(w)
out, at, end, echo, steps = b"", 0, time.time() + 25, [], job["type"]
while time.time() < end:
    ready = select.select([fd] + ([other[0]] if other else []), [], [], 0.05)[0]
    if other and other[0] in ready: os.read(other[0], 65536)
    if fd in ready:
        try: d = os.read(fd, 65536)
        except OSError: break
        if not d: break
        out += d
    if steps and steps[0][0].encode() in out[at:]:
        time.sleep(0.15)
        for name, content in (steps[0][2] if len(steps[0]) > 2 else {}).items(): open(name, "w").write(content)
        echo.append(bool(termios.tcgetattr(fd)[3] & termios.ECHO))
        at = len(out); os.write(fd, steps.pop(0)[1].encode())
_, st = os.waitpid(pid, 0)
print(json.dumps({"text": out.decode("utf8", "replace"), "code": os.waitstatus_to_exitcode(st), "echo": echo, "left": len(steps)}))
`;
/** `cols`: the width of the terminal. `other`: stdout and stderr are another terminal, with this width, as an agent can make one. */
/** `type`: what the person types, each after the text that Stet shows, and files that another program writes just before. */
export type Typed = [string, string, Record<string, string>?][];
export async function onTerminal(o: { cmd: string[]; cwd: string; env: Record<string, string>; type: Typed; stdin?: string; cols?: number; other?: number }) {
  const p = Bun.spawn(["python3", "-I", "-c", PTY], { stdin: new Blob([JSON.stringify(o)]), stdout: "pipe", stderr: "inherit" });
  return JSON.parse(await new Response(p.stdout).text()) as { text: string; code: number; echo: boolean[]; left: number };
}
