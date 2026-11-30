# Screenshots of the site at desktop and phone width. Usage: python3 -I _demo/shots.py <website dir>
import sys, pathlib
from playwright.sync_api import sync_playwright
root = pathlib.Path(sys.argv[1]).resolve()
with sync_playwright() as p:
    b = p.chromium.launch()
    for name, w in [("desktop", 1440), ("phone", 390)]:
        pg = b.new_page(viewport={"width": w, "height": 900}, device_scale_factor=1 if w > 1000 else 2)
        for page in ["index", "spec"]:
            pg.goto((root / f"{page}.html").as_uri())
            pg.screenshot(path=str(root / "_screens" / f"{page}-{name}.png"), full_page=True)
            sw = pg.evaluate("document.documentElement.scrollWidth")
            print(page, name, "scrollWidth", sw, "viewport", w)
    og = b.new_page(viewport={"width": 1200, "height": 630})
    og.goto((root / "_demo" / "og.html").as_uri())
    og.screenshot(path=str(root / "og.png"))
    b.close()
