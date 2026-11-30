# Checks that every output line in the page's terminal blocks appears in fresh CLI output.
# Skips file blocks (class "file") and the mcp.json config block. Timestamps are compared as TS.
# Usage: python3 -I _demo/verify.py index.html <run.sh output file>
import sys, re, html
page = open(sys.argv[1]).read(); out = open(sys.argv[2]).read()
ts = lambda s: re.sub(r'^\d{4}-\d\d-\d\dT[\d:.]+Z', 'TS', s.rstrip())
outlines = {ts(l) for l in out.splitlines()}
bad = n = 0
for attrs, blk in re.findall(r'<pre([^>]*)>(.*?)</pre>', page, re.S):
    if 'file' in attrs or 'mcp.json' in blk: continue
    for l in html.unescape(re.sub(r'<[^>]+>', '', blk)).splitlines():
        if not l.strip() or l.startswith('$ ') or l.startswith('    --'): continue  # prompts / continued command lines
        n += 1
        if ts(l) not in outlines: bad += 1; print("NOT IN OUTPUT:", l)
print(f"checked {n} output lines, {bad} missing")
