"""Draws docs/images/banner.png and docs/images/social-preview.png with Edge or Chrome, in a profile of its own.
Run it from anywhere: python brand/pictures.py
brand/shots/devices.png is the window of `netsonde --sample --view=devices`, 1240 by 800 at 225 percent."""
import base64, pathlib, re, subprocess, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BROWSER = next(p for p in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe") if pathlib.Path(p).exists())
TEXT, SOFT, OUTLINE = "#eef0f2", "#b9c0ca", "#3a3f47"
SHOT = "data:image/png;base64," + base64.b64encode((ROOT / "brand/shots/devices.png").read_bytes()).decode()
SHOT_SIZE = 2762, 1786

def logo(x, y, h):
    s = (ROOT / "brand/logo-on-dark.svg").read_text(encoding="utf-8")
    s = s[s.index("<svg"):]
    _, _, w, vh = map(float, re.search(r'viewBox="([^"]+)"', s)[1].split())
    tag = re.match(r"<svg[^>]*>", s)[0]
    return s.replace(tag, re.sub(r'\s(width|height)="[^"]*"', "", tag)[:-1] + f' x="{x}" y="{y}" width="{h*w/vh}" height="{h}">', 1)

def words(x, y, size, lines, color=TEXT, weight=600, step=1.14):
    tight = -0.018 * size if size > 60 else 0
    return "".join(f'<text x="{x}" y="{y+i*size*step}" font-size="{size}" font-weight="{weight}" letter-spacing="{tight}" fill="{color}">{l}</text>' for i, l in enumerate(lines))

def app(x, y, scale, corner):
    w, h = (n * scale for n in SHOT_SIZE)
    box = f'x="{x}" y="{y}" width="{w}" height="{h}" rx="{corner}"'
    return f'<clipPath id="app"><rect {box}/></clipPath><rect {box} filter="url(#shadow)"/><image href="{SHOT}" x="{x}" y="{y}" width="{w}" height="{h}" clip-path="url(#app)"/><rect {box} fill="none" stroke="{OUTLINE}" stroke-width="2"/>'

def light(name, x, y, r, color, strength):
    return f'<radialGradient id="{name}" gradientUnits="userSpaceOnUse" cx="{x}" cy="{y}" r="{r}"><stop offset="0" stop-color="{color}" stop-opacity="{strength}"/><stop offset="1" stop-color="{color}" stop-opacity="0"/></radialGradient>'

def picture(w, h, corner, cell, crosses, body):
    """The dark ground with its grid, and `crosses` on some corners of the grid, counted in cells."""
    full = lambda fill: f'<rect width="{w}" height="{h}" fill="{fill}"/>'
    a = cell * .15
    marks = "".join(f'<path d="M{x*cell-a} {y*cell}h{2*a}M{x*cell} {y*cell-a}v{2*a}" stroke="{SOFT}" stroke-width="{cell/24}"/>' for x, y in crosses)
    return f'''<!doctype html><meta charset="utf-8"><style>html,body{{margin:0;background:transparent}}svg{{display:block}}text{{font-family:"Segoe UI Variable Display","Segoe UI",sans-serif}}</style>
<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}"><defs>{light("teal", w*.08, h, w*.54, "#17424c", .62)}{light("green", w*.62, 0, w*.46, "#2c3a12", .55)}{light("fade", w*.32, h*.84, w*.48, "#fff", 1)}
<pattern id="grid" width="{cell}" height="{cell}" patternUnits="userSpaceOnUse"><path d="M{cell} 0H0V{cell}" fill="none" stroke="#8fb7bf" stroke-opacity=".2" stroke-width="{cell/40}"/></pattern><mask id="near">{full("url(#fade)")}</mask>
<filter id="shadow" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="{h*.027}" stdDeviation="{h*.044}" flood-color="#000" flood-opacity=".55"/></filter><clipPath id="edge"><rect width="{w}" height="{h}" rx="{corner}"/></clipPath></defs>
<g clip-path="url(#edge)">{full("#0b0c0e")}{full("url(#teal)")}{full("url(#green)")}<g mask="url(#near)">{full("url(#grid)")}</g>{marks}{body}</g></svg>'''

def save(html, w, h, to):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        f = pathlib.Path(d) / "p.html"; f.write_text(html, encoding="utf-8")
        subprocess.run([BROWSER, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1", "--default-background-color=00000000", f"--user-data-dir={d}/e", f"--window-size={w},{h}", f"--screenshot={to}", f.as_uri()], check=True, capture_output=True, timeout=60)

if __name__ == "__main__":
    images = ROOT / "docs/images"
    save(picture(2400, 900, 72, 60, [(16, 4), (1, 11), (15, 14), (8, 14)],
        logo(112, 112, 100) + words(108, 392, 108, ["Know what’s new", "on your network"])
        + words(112, 619, 40, ["Netsonde runs Nmap, remembers every scan,", "and shows you what is different."], SOFT, 400, 1.42)
        + app(1090, 96, .67, 40)), 2400, 900, images / "banner.png")
    # Sites cut this one to their own shape and fill what is see-through, so its corners stay square.
    save(picture(1280, 640, 0, 40, [(13, 3), (1, 15), (12, 15)],
        logo(64, 64, 62) + words(61, 252, 76, ["Know what’s", "new on your", "network"])
        + words(64, 492, 28, ["Netsonde runs Nmap and shows", "what changed since the last scan"], SOFT, 400, 1.42)
        + app(590, 72, .44, 26)), 1280, 640, images / "social-preview.png")
