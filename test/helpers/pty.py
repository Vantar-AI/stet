# Runs commands on a pseudo terminal, 8 at a time. stdin: JSON [{"cmd": [...], "cols": n, "cwd": dir}], stdout: JSON [{"text", "code"}].
import concurrent.futures, fcntl, json, os, pty, select, struct, subprocess, sys, termios


def run(job):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, job["cols"], 0, 0))
    p = subprocess.Popen(job["cmd"], cwd=job["cwd"], stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    out = b""
    # The slave stays open here: macOS can drop what nobody has read yet when the last one closes it.
    while True:
        ended = p.poll() is not None
        if select.select([master], [], [], 0.05)[0]:
            out += os.read(master, 65536)
        elif ended:
            break
    os.close(slave)
    os.close(master)
    return {"text": out.decode("utf8", "replace"), "code": p.wait()}


with concurrent.futures.ThreadPoolExecutor(8) as pool:
    print(json.dumps(list(pool.map(run, json.load(sys.stdin)))))
