# Viewport crops: python3 -I _demo/crop.py <website dir> <width> <scrollY> <out>
import sys, pathlib
from playwright.sync_api import sync_playwright
root = pathlib.Path(sys.argv[1]).resolve(); w=int(sys.argv[2]); y=int(sys.argv[3])
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={"width": w, "height": 900 if w>1000 else 844}, device_scale_factor=1)
    pg.goto((root / (sys.argv[5] if len(sys.argv)>5 else "index.html")).as_uri()); pg.evaluate(f"document.documentElement.style.scrollBehavior='auto';window.scrollTo(0,{y})")
    pg.screenshot(path=str(root/"_screens"/sys.argv[4])); b.close()
