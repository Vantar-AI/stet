// The Node build of Stet on a terminal of its own, with a person who types.
/** The Node build on a terminal of its own. `type`: what the person types, each after the text that Stet shows. */
const PTY = `
import json, os, pty, select, sys, termios, time
job = json.load(sys.stdin)
r, w = os.pipe()
pid, fd = pty.fork()
if pid == 0:
    os.close(w)
    if job.get("stdin") is not None: os.dup2(r, 0)
    os.chdir(job["cwd"]); os.execvpe(job["cmd"][0], job["cmd"], {**os.environ, **job["env"]})
os.close(r)
if job.get("stdin") is not None: os.write(w, job["stdin"].encode())
os.close(w)
out, at, end, echo, steps = b"", 0, time.time() + 25, [], job["type"]
while time.time() < end:
    if select.select([fd], [], [], 0.05)[0]:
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
/** `type`: what the person types, each after the text that Stet shows, and files that another program writes just before. */
export type Typed = [string, string, Record<string, string>?][];
export async function onTerminal(o: { cmd: string[]; cwd: string; env: Record<string, string>; type: Typed; stdin?: string }) {
  const p = Bun.spawn(["python3", "-I", "-c", PTY], { stdin: new Blob([JSON.stringify(o)]), stdout: "pipe", stderr: "inherit" });
  return JSON.parse(await new Response(p.stdout).text()) as { text: string; code: number; echo: boolean[]; left: number };
}
