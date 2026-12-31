"""Part of `leash scan`: looks at what the Claude app is able to do on your Mac, what it stores there and which rights it has.
It only reads files and asks macOS (codesign, and the names of keychain entries, not the passwords). It sends nothing."""
import gzip, json, sqlite3, sys, time, zlib
from collections import Counter, defaultdict
from .common import *
def say(*a): print(*a)
def head(t): say(f"\n=== {t} ==="); print("   ...", t, file=sys.stderr, flush=True)
def show(p): return str(p).replace(str(HOME), "~")
def text(b): return re.sub(r"[^ -~]+", " ", b.decode("latin1")).strip()

BEHAVIOUR = {
 "Device check words": r"device_check\w*|DeviceCheck|AppAttest|DCDevice",
 "Canvas and graphics readout": r"UNMASKED_(?:VENDOR|RENDERER)\w*|WEBGL_debug_renderer_info",
 "Audio or font fingerprint": r"OfflineAudioContext|queryLocalFonts",
 "Hardware ID": r"IOPlatformUUID|IOPlatformSerialNumber|\bioreg\b|system_profiler|machine-id\b|machineIdSync|kern\.uuid|hw\.uuid",
 "Security state of the Mac": r"\bfdesetup\b|\bcsrutil\b|FileVault|CrowdStrike|\bXProtect\b",
 "VPN, proxy, Wi-Fi": r"resolveProxy|\bscutil\b|\butun\d*\b|CoreWLAN|NEVPNManager",
 "Screen, keyboard, clipboard": r"desktopCapturer|CGEventTapCreate|CGWindowListCreateImage|clipboard\.readText",
 "Browser data folders": r"Google/Chrome[\w/ ]{0,30}|NativeMessagingHosts|Login Data\b",
}
RX = {k: re.compile(v.encode()) for k, v in BEHAVIOUR.items()}
START = re.compile(rb"\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync)\(\s*[\"'`]([^\"'`\n]{1,80})")
ADDRESS = re.compile(rb"[\"'`](?:https://[\w.-]*(?:anthropic|claude)\w*\.\w+)?(/(?:api|v1)/[\w$./{}:-]{3,140})")
MACHO = {b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe"}
SHOWN = 6   # print at most this many places per topic and file, or the report gets too long

def asar(p):
    """Unpack an .asar archive, the format in which Electron apps ship their code: a JSON index, then all the files in a row."""
    with p.open("rb") as f:
        f.read(4); size = int.from_bytes(f.read(4), "little"); f.read(4)
        index = json.loads(f.read(int.from_bytes(f.read(4), "little")))
        def walk(node, path):
            for n, e in node.get("files", {}).items():
                if "files" in e: yield from walk(e, path + n + "/")
                elif "offset" in e: f.seek(8 + size + int(e["offset"])); yield path + n, f.read(e["size"])
        yield from walk(index, "")
def app_parts():
    """Every file of the app, including those inside archives, so the report can name the exact file."""
    for p in files(APP):
        if p.suffix == ".asar":
            try:
                for n, d in asar(p): yield f"{p.name}:{n}", d
                continue
            except Exception as e: say("could not open archive, searched it as one block:", p.name, e)
        yield str(p.relative_to(APP / "Contents")) if (APP / "Contents") in p.parents else p.name, read(p)

def code():
    head("1 Behaviour in the app code (a match shows ability, not use)")
    hits, started, address, packed, native = defaultdict(dict), defaultdict(set), defaultdict(set), Counter(), []
    for name, d in app_parts():
        if name.endswith((".br", ".gz", ".zst", ".zip", ".tar")): packed[name.rsplit(".", 1)[1]] += 1
        engine = "Electron Framework" in name
        for k, r in RX.items():
            if engine: continue
            c = Counter(); n = 0
            for m in r.finditer(d):
                n += 1; c[(m[0].decode("latin1"), text(d[max(0, m.start() - 90):m.end() + 90]))] += 1
            if n: hits[k][name] = (n, c)
        if ".asar" in name or name.endswith((".js", ".dylib")):
            for m in START.finditer(d): started[text(m[1])].add(name)
            for m in ADDRESS.finditer(d): address[m[1].decode()].add(name)
        if d[:4] in MACHO or name.endswith(".img"): native.append((name, d))
    for k in RX:
        say(f"\n--- {k} ---")
        if not hits[k]: say("none found")
        for name, (n, c) in sorted(hits[k].items(), key=lambda x: -x[1][0]):
            say(f"{n} | {name}")
            for (word, ctx), _ in c.most_common(SHOWN): say(f"      {word} : {ctx}")
            if len(c) > SHOWN: say(f"      ({len(c) - SHOWN} more different places not shown)")
    say("\n(The Electron Framework is the browser engine. Its own hits are left out.)")
    say("Compressed files inside the app, not searched:", dict(packed) or "none")
    head("2 Programs that the code starts by a fixed name")
    for s, f in sorted(started.items()): say(s, "|", ", ".join(sorted(f)[:2]))
    if not started: say("none found")
    head("3 Server addresses (paths) written in the code")
    for s, f in sorted(address.items()): say(s, "|", ", ".join(sorted({x.split(":")[0] for x in f})))
    if not address: say("none found")
    head("4 Native parts: Apple frameworks named in each file")
    for name, d in native:
        if "Electron Framework" in name: continue
        fw = sorted({m.decode() for m in re.findall(rb"/System/Library/(?:Private)?Frameworks/(\w+)\.framework", d)})
        say(f"{name} | {len(d) // 1024} KB | {', '.join(fw) or 'none named'}")

def unpack(raw):
    """The content of a cached response, or None if this Python version can't unpack it."""
    klen = int.from_bytes(raw[12:16], "little"); end = raw.find(b"\xd8\x41\x0d\x97\x45\x6f\xfa\xf4", 24 + klen)
    body = raw[24 + klen:end if end > 0 else None]
    m = re.search(rb"(?i)content-encoding:\s*(\w+)", raw[end:] if end > 0 else b"")
    kind = m[1].lower() if m else b""
    try:
        if kind == b"gzip": return gzip.decompress(body)
        if kind == b"deflate": return zlib.decompress(body)
        if kind == b"zstd":
            from compression import zstd
            return zstd.decompress(body)
        return None if kind == b"br" else body
    except Exception: return None
def flags_in(o):
    """Search a JSON value for lists of feature switches, however deep they are, and give back each switch with its value."""
    if isinstance(o, dict):
        for k, v in o.items():
            if re.search(r"(?i)^(features|feature_?gates|flags|growthbook)$", str(k)) and isinstance(v, dict):
                for n, e in v.items(): yield n, e
            yield from flags_in(v)
    elif isinstance(o, list):
        for v in o: yield from flags_in(v)
def state(v):
    for k in ("on", "value", "defaultValue"):
        if isinstance(v, dict) and k in v: v = v[k]
    return ("on" if v else "off") if isinstance(v, bool) else f"set ({type(v).__name__})"
def remote():
    head("5 Remote switches stored on this Mac (names and on/off, no other values)")
    found, locked = {}, 0
    for st, url, raw in cache():
        if st != "MAIN APP" or not OWN.search(urlsplit(url).hostname or "") or not re.search(r"feature|growthbook|bootstrap|statsig|flag", url, re.I): continue
        body = unpack(raw)
        if body is None: locked += 1; say("cannot unpack:", shape(url)); continue
        try: found[shape(url)] = dict(flags_in(json.loads(body)))
        except (ValueError, RecursionError): pass
    for p in DATA.iterdir() if DATA.exists() else []:
        if p.is_file() and p.stat().st_size < 30_000_000:
            try: f = dict(flags_in(json.loads(read(p))))
            except (ValueError, RecursionError): continue
            if f: found[p.name] = f
    for src, f in found.items():
        if not f: continue
        say(f"\n{src}: {len(f)} switches")
        for n, v in sorted(f.items()): say("  ", n if len(n) <= 80 else n[:80] + "...", "|", state(v))
    if not any(found.values()): say("no readable switch list found. Lists that could not be unpacked:", locked)
    say("\nThe switch of the old Umber Finch check was 4002574122, per the public audits of 20.3155.1 (sources in README.md):",
        next((state(f["4002574122"]) + " in " + s for s, f in found.items() if "4002574122" in f), "not in the lists above"))

def size(p):
    s = [f.stat() for f in files(p)] if p.is_dir() else [p.stat()]
    return f"{sum(x.st_size for x in s) // 1024} KB | {len(s)} files | newest {time.strftime('%Y-%m-%d', time.localtime(max((x.st_mtime for x in s), default=0)))}"
def inventory(root, only=""):
    if not root.exists(): return say(show(root), "| not present")
    try: items = sorted(p for p in root.iterdir() if re.search(only, p.name, re.I))
    except OSError as e: return say(show(root), "| macOS refused:", e.strerror)
    for p in items:
        try: say(show(p), "|", size(p))
        except OSError as e: say(show(p), "| unreadable:", e.strerror)
def stores():
    head("6 Local stores (names, sizes and dates, no content)")
    inventory(DATA); LIBRARY = HOME / "Library"
    for d in ("Caches", "HTTPStorages", "WebKit", "Saved Application State", "Logs", "Group Containers", "Containers"): inventory(LIBRARY / d, "claude|anthropic")
    inventory(HOME / ".claude"); inventory(HOME, r"^\.claude\.json")
    say("\nWebsites with an IndexedDB store:")
    c = Counter()
    for p in DATA.rglob("*.indexeddb.leveldb"):
        h = re.sub(r"_\d+$", "", p.name.split(".indexeddb")[0].split("_", 1)[-1])
        c[(store(p), h if OWN.search(h) else "other websites")] += 1
    for (s, h), n in c.items(): say(n, "|", s, "|", h)
    say("\nPreference names:")
    for p in (LIBRARY / "Preferences").glob("*nthropic*.plist"):
        try: say(show(p), "|", ", ".join(sorted(plistlib.loads(read(p)))))
        except Exception as e: say(show(p), "unreadable", e)
    say("\nLocal storage names about devices, checks or tracking (main store):")
    names = Counter()
    for p in files(DATA / "Local Storage"):
        for m in re.findall(rb"[\w.:-]{0,50}(?:device|finch|summit|fingerprint|sift|datadog|_dd_|growthbook|statsig|telemetry|consent)[\w.:-]{0,50}", read(p)): names[m.decode()] += 1
    for n, k in names.most_common(60): say(k, "|", re.sub(r"[0-9a-f-]{20,}", "<id>", n))
    say("\nKeychain entries (names only; macOS hides some app entries from this list):")
    k = {m for m in re.findall(r'"(?:svce|srvr)"<blob>="([^"]+)"', run("security", "dump-keychain")) if re.search("claude|anthropic", m, re.I)}
    say("\n".join(sorted(k)) or "none listed")

def rights():
    head("7 Rights on the Mac")
    say("Privacy permissions given (needs Full Disk Access for the terminal; if refused, use System Settings, Privacy & Security):")
    for db in (HOME / "Library/Application Support/com.apple.TCC/TCC.db", Path("/Library/Application Support/com.apple.TCC/TCC.db")):
        try:
            q = sqlite3.connect(f"file:{str(db).replace(' ', '%20')}?mode=ro", uri=True)
            for s, c, a in q.execute("select service, client, auth_value from access where client like '%claude%' or client like '%anthropic%'"):
                say("  ", s.replace("kTCCService", ""), "|", c, "|", {0: "denied", 2: "allowed", 3: "limited"}.get(a, a))
            q.close()
        except sqlite3.Error as e: say("  ", show(db), "| refused:", e)
    say("\nBackground items in the launch folders:")
    n = [p for r in (HOME / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons"), Path("/Library/PrivilegedHelperTools")) for p in files(r)
         if re.search(rb"(?i)claude|anthropic", p.name.encode() + read(p)[:20000])]
    say("\n".join(map(show, n)) or "none found")
    say("\nBrowser bridge files:")
    say("\n".join(show(p) for p in (HOME / "Library/Application Support").glob("**/NativeMessagingHosts/*nthropic*")) or "none found")
    try: info = plistlib.loads(read(APP / "Contents/Info.plist"))
    except Exception: info = {}
    say("\nLink types that open the app:", ", ".join(s for t in info.get("CFBundleURLTypes", []) for s in t.get("CFBundleURLSchemes", [])) or "none")
    say("File types that the app can open:", ", ".join(sorted({x for t in info.get("CFBundleDocumentTypes", []) for x in t.get("LSItemContentTypes", []) + t.get("CFBundleTypeExtensions", [])})) or "none")
    say("\nEntitlements of each packed app and helper:")
    for d, dirs, _ in os.walk(APP):
        if d.endswith((".app", ".appex", ".xpc", ".systemextension")):
            try: e = plistlib.loads(run("codesign", "-d", "--entitlements", "-", "--xml", d).encode())
            except Exception: e = {}
            say("  ", Path(d).name, "|", ", ".join(k for k, v in e.items() if v) or "none read")

def scan():
    say(f"Claude {version()}, {time.strftime('%Y-%m-%d %H:%M')}")
    for part in (code, remote, stores, rights):
        try: part()
        except Exception as e: say(f"THIS PART STOPPED EARLY ({part.__name__}):", type(e).__name__, e); print("Problem in", part.__name__, e, file=sys.stderr)
