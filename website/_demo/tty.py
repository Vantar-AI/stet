# Run a command with stdout attached to a pseudo-TTY so stet prints its human output.
import os, pty, subprocess, sys
m, s = pty.openpty()
p = subprocess.Popen(sys.argv[1:], stdout=s, stderr=s, stdin=subprocess.DEVNULL)
os.close(s)
buf = b""
while True:
    try:
        d = os.read(m, 65536)
    except OSError:
        break
    if not d:
        break
    buf += d
p.wait()
sys.stdout.write(buf.decode().replace("\r\n", "\n"))
sys.exit(p.returncode)
