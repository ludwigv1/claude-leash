"""Part of `leash scan`: the short overview, with the app version, the Sift block, traces of the device check, live connections and cookie names. It only reads."""
import os, plistlib, re, shutil, socket, sqlite3, subprocess, tempfile, time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
H = Path.home(); LIB = H / "Library/Application Support"; D = LIB / "Claude"
APPS = [p for p in (Path("/Applications/Claude.app"), H / "Applications/Claude.app") if p.exists()]
def head(t): print(f"\n=== {t} ===")
def show(p): return str(p).replace(str(H), "~")
def run(*a):
    try: return subprocess.run(a, capture_output=True, text=True).stdout
    except OSError: return ""
def files(root):
    for d, _, names in os.walk(root):
        for n in names: yield Path(d) / n
def read(p):
    try: return p.read_bytes()
    except OSError: return b""

def scan():
    head("1 App version")
    for a in APPS:
        try: print(show(a), plistlib.loads(read(a / "Contents/Info.plist")).get("CFBundleShortVersionString"))
        except Exception as e: print(show(a), "version unreadable:", e)
    print("Data folder readable:", os.access(D, os.R_OK))

    head("2 Sift block")
    try: ips = sorted({x[4][0] for x in socket.getaddrinfo("s-cdn.anthropic.com", 443)})
    except OSError: ips = []
    print("s-cdn.anthropic.com ->", ips or "no address", "=> UNCLEAR (offline?)" if not ips else "=> BLOCKED" if set(ips) <= {"0.0.0.0", "::"} else "=> NOT BLOCKED")

    head("3 Device-check files (by file name)")
    rx = re.compile(r"umber.?finch|glistening.?summit|device.?check", re.I)
    hits = [p for r in [D, *APPS] for p in files(r) if rx.search(p.name)]
    print("\n".join(time.strftime("%Y-%m-%d %H:%M", time.localtime(p.stat().st_mtime)) + " | " + show(p) for p in hits) or "none found")

    head("4 Device-check names inside the app code and local storage")
    words = [b"umber-finch", b"glistening", b"device_check_token", b"SendBrowserReport", b"s-cdn.anthropic.com"]
    c = Counter()
    places = [p for r in [D / "Local Storage", *APPS] for p in files(r)] + list(D.glob("*.json"))
    for p in places:
        low = read(p).lower()
        for w in words:
            if w.lower() in low: c[(w.decode(), show(p))] += 1
    print("\n".join(f"{w} | {p}" for w, p in c) or "none found")

    head("5 Browser bridge files")
    hits = [p for p in LIB.glob("**/NativeMessagingHosts/*nthropic*")]
    print("\n".join(show(p) for p in hits) or "none found")

    head("6 Running processes and background items")
    ps = [l.strip() for l in run("ps", "-axo", "pid=,comm=").splitlines() if "Claude.app/" in l]
    print("\n".join(ps) or "Claude is not running")
    for r in (H / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")):
        for p in files(r):
            if re.search("claude|anthropic", p.name, re.I): print("background item:", show(p))

    head("7 Live connections")
    pids = ",".join(l.split()[0] for l in ps)
    out = run("lsof", "-nP", "-a", "-i", "-p", pids).splitlines()[1:] if pids else []
    live = Counter((l.split()[0], l.split("->")[1].split()[0]) for l in out if "->" in l)
    print("\n".join(f"{n} -> {ip} x{k}" for (n, ip), k in live.most_common()) or "none seen")

    head("8 Servers in the app cache")
    c = Counter()
    for p in files(D):
        if "Cache_Data" in p.parts and p.name.endswith("_0"):
            d = read(p); key = d[24:24 + int.from_bytes(d[12:16], "little")]
            u = re.findall(rb"https?://[^\s]+", key)
            if u: c[urlsplit(u[-1].decode("latin1")).hostname] += 1
    print("\n".join(f"{n} | {h}" for h, n in c.most_common()) or "none found")

    head("9 Cookies (names only)")
    for p in files(D):
        if p.name == "Cookies":
            try:
                with tempfile.TemporaryDirectory() as t:
                    q = shutil.copy(p, t); db = sqlite3.connect(q)
                    for h, n in sorted(set(db.execute("select host_key, name from cookies"))): print(h, "|", n)
                    db.close()
            except Exception as e: print(show(p), "unreadable:", e)
