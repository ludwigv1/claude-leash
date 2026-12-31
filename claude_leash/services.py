"""Part of `leash scan`: shows which other companies' services appear in the app's code, cache and cookies.
It only reads, and it doesn't print chat text or IDs."""
import re, shutil, sqlite3, tempfile
from collections import Counter
from datetime import datetime, timedelta
from .common import *
def say(*a): print(*a)
def head(t): say(f"\n=== {t} ===")
VENDORS = {"Sift": r"siftscience|hexagon-cdn|s-cdn\.anthropic|\b_sift\b", "Datadog": r"datadoghq|browser-intake|DD_RUM", "Sentry": r"sentry\.io|sentry_key",
 "Segment": r"segment\.(io|com)|analytics\.js", "Statsig": r"statsig", "GrowthBook": r"growthbook", "Intercom": r"intercom(cdn)?\.(io|com)|intercomSettings",
 "Meta": r"connect\.facebook\.net|\bfbq\(|_fbp\b", "Google ads/analytics": r"googletagmanager|google-analytics|doubleclick|\bgtag\(", "LinkedIn ads": r"snap\.licdn|px\.ads\.linkedin",
 "TikTok ads": r"analytics\.tiktok|\bttq\b", "Reddit ads": r"redditstatic|\brdt\(", "X ads": r"static\.ads-twitter|\btwq\(", "Stripe": r"js\.stripe|m\.stripe", "hCaptcha": r"hcaptcha",
 "Cloudflare challenge": r"challenges\.cloudflare", "FingerprintJS": r"fingerprintjs|fpjs", "Umber Finch": r"umber[-_ ]?finch", "Glistening Summit": r"glistening[-_ ]?summit", "Device check": r"device_check|DeviceCheck|AppAttest"}

def scan():
    head(f"1 App version {version()}")
    head("2 Services named in the app's own files (named in code is not proof of use)")
    rx = {k: re.compile(v.encode(), re.I) for k, v in VENDORS.items()}
    for p in files(APP):
        d = read(p)
        for k, r in rx.items():
            n = sum(1 for _ in r.finditer(d))
            if n: say(f"{k} | {n} | {p.relative_to(APP)}")

    head("3 Servers named in the app's own files")
    for h, fs in sorted(code_hosts().items(), key=lambda x: (not OWN.search(x[0]), x[0])): say(("own  " if OWN.search(h) else "other"), "|", h, "|", ", ".join(sorted(fs)[:3]))

    head("4 What macOS lets the app ask for")
    say(run("codesign", "-d", "--entitlements", "-", "--xml", str(APP)).strip() or "no entitlements read")
    try:
        for k, v in plistlib.loads(read(APP / "Contents/Info.plist")).items():
            if k.endswith("UsageDescription"): say(k, "|", v)
    except Exception as e: say("Info.plist unreadable", e)

    head("5 Servers contacted, by storage area (cached downloads only)")
    hosts, paths = Counter(), Counter()
    for st, url, d in cache():
        h = urlsplit(url).hostname or "?"
        hosts[(st, h)] += 1
        if OWN.search(h) and st == "MAIN APP": paths[shape(url)] += 1
    for (st, h), n in sorted(hosts.items(), key=lambda x: (x[0][0] != "MAIN APP", x[0][0], -x[1])): say(st, "|", n, "|", h)

    head("6 Claude addresses used by the main app (IDs hidden)")
    for s, n in paths.most_common(150): say(n, "|", s)

    head("7 Tracking and device cookies, with first-set date")
    want = re.compile(r"_fbp|__ssid|device|intercom|_ga|_gcl|consent|stripe|_dd_s|ajs_|_px|hmt_id|^m$|visid", re.I)
    for p in files(DATA):
        if p.name != "Cookies": continue
        try:
            with tempfile.TemporaryDirectory() as t:
                db = sqlite3.connect(shutil.copy(p, t))
                for h, n, c in db.execute("select host_key, name, creation_utc from cookies order by creation_utc"):
                    if want.search(n) and (store(p) == "MAIN APP" or OWN.search(h.lstrip("."))):
                        say(store(p), "|", (datetime(1601, 1, 1) + timedelta(microseconds=c)).strftime("%Y-%m-%d %H:%M"), "UTC |", h, "|", n)
                db.close()
        except Exception as e: say("unreadable cookie file", e)

    head("8 Glistening Summit timer in local storage")
    hit = False
    for p in files(DATA):
        if "leveldb" not in str(p): continue
        for m in re.finditer(rb"glistening_summit[\w.]*", read(p)):
            tail = re.search(rb"\d[\d.]*", p.read_bytes()[m.end():m.end() + 40])
            say(m[0].decode(), "| number after it:", tail[0].decode() if tail else "none", "|", store(p)); hit = True
    if not hit: say("none found")

    head("9 Servers named in the app's log files")
    logs = Counter()
    for p in files(HOME / "Library/Logs/Claude"):
        for h in re.findall(rb"(?:https?|wss?)://([\w-]+(?:\.[\w-]+)+)", read(p)): logs[h.decode()] += 1
    for h, n in logs.most_common(60): say(n, "|", h)
