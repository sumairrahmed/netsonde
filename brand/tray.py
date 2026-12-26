"""Makes crates/app/assets/brand/tray-white.ico and tray-black.ico, the one-colour icons beside the clock.
Run it from anywhere: python brand/tray.py. Up to 24 pixels they have the shapes of icon-tiny.svg, above that those of icon-white.svg."""
import html, json, pathlib, re, struct, subprocess, tempfile
from pictures import BROWSER, ROOT

SIZES = [16, 20, 24, 28, 32, 40, 48]
TINY = '''<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256"><mask id="m"><rect width="256" height="256" fill="#fff"/><path d="M40 40H216V152H184V184H152V216H104V184H72V152H40Z" fill="#000"/><path d="M80 0H112V96H80ZM144 0H176V96H144Z" fill="#fff"/></mask><rect x="8" y="8" width="240" height="240" rx="48" fill="#ffffff" mask="url(#m)"/></svg>'''
LARGE = (ROOT / "brand/icon-white.svg").read_text(encoding="utf-8")

def coverage():
    """How much of each pixel the shape covers, for every size."""
    page = f'''<!doctype html><meta charset="utf-8"><pre id="out"></pre><script>
const art = {json.dumps([TINY, LARGE])}, sizes = {SIZES};
Promise.all(art.map(a => new Promise(done => {{ const i = new Image(); i.onload = () => done(i); i.src = "data:image/svg+xml," + encodeURIComponent(a) }}))).then(images => {{
  const all = sizes.map(s => {{ const c = document.createElement("canvas"); c.width = c.height = s; const g = c.getContext("2d"); g.drawImage(images[s <= 24 ? 0 : 1], 0, 0, s, s);
    return Array.from(g.getImageData(0, 0, s, s).data).filter((_, i) => i % 4 == 3) }});
  document.getElementById("out").textContent = "BEGIN" + JSON.stringify(all) + "END" }})</script>'''
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        f = pathlib.Path(d) / "p.html"; f.write_text(page, encoding="utf-8")
        out = subprocess.run([BROWSER, "--headless=new", "--disable-gpu", f"--user-data-dir={d}/e", "--virtual-time-budget=4000", "--dump-dom", f.as_uri()], check=True, capture_output=True, timeout=60).stdout.decode()
    return json.loads(html.unescape(re.search(r"BEGIN(\[\[.*\]\])END", out)[1]))

def ico(alphas, shade):
    images = []
    for s, a in zip(SIZES, alphas):
        rows = b"".join(bytes(v for x in range(s) for v in (shade, shade, shade, a[y * s + x])) for y in reversed(range(s)))
        images.append(struct.pack("<IiiHHIIiiII", 40, s, 2 * s, 1, 32, 0, 0, 0, 0, 0, 0) + rows + bytes((s + 31) // 32 * 4 * s))
    at, head = 6 + 16 * len(SIZES), struct.pack("<HHH", 0, 1, len(SIZES))
    for s, i in zip(SIZES, images): head += struct.pack("<BBBBHHII", s, s, 0, 0, 1, 32, len(i), at); at += len(i)
    return head + b"".join(images)

if __name__ == "__main__":
    alphas = coverage()
    for name, shade in ("white", 255), ("black", 0): (ROOT / f"crates/app/assets/brand/tray-{name}.ico").write_bytes(ico(alphas, shade))
    for row in range(16): print("".join(" .:*#"[alphas[0][row * 16 + x] * 4 // 255] * 2 for x in range(16)))
