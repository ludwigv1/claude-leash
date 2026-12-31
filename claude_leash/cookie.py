"""`leash cookie WORD`: finds out where a website's cookie in the Claude app came from.
It only reads, and it never prints what is inside a cookie."""
import json, re, shutil, sqlite3, sys, tempfile, time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from . import common
from .common import DATA, HOME, files, read, shape, store
WORD = ""   # the website to look for, set in scan()
def say(*a): print(*a)
def head(t): say(f"\n=== {t} ==="); print("   ...", t, file=sys.stderr, flush=True)
def when(c): return (datetime(1601, 1, 1) + timedelta(microseconds=c)).strftime("%Y-%m-%d %H:%M:%S") if c else "none"
def mtime(p): return datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
def hide(s):
    """Take out IDs, mail addresses and everything after the '?' in a link, so the result has less private data in it."""
    s = re.sub(r"\?[^\s\"']*", "?<hidden>", s)
    s = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", "<mail>", s)
    return re.sub(r"[A-Za-z0-9_-]{25,}", "<id>", s)
def rows(name, sql, args=()):
    """Read from a copy of the database, because Claude may be using the original. Recent changes can still be in the -wal and -journal files."""
    with tempfile.TemporaryDirectory() as t:
        for end in ("", "-wal", "-journal"):
            p = DATA / (name + end)
            if p.exists(): shutil.copy(p, t)
        db = sqlite3.connect(Path(t) / name); db.row_factory = sqlite3.Row
        try: return [dict(r) for r in db.execute(sql, args)]
        finally: db.close()

def cookie():
    head("1 The cookie (times in UTC, no value)")
    all_ = rows("Cookies", "select * from cookies order by creation_utc")
    mine = [r for r in all_ if WORD in r["host_key"].lower()]
    if not mine: say("no cookie found for", WORD)
    for r in mine:
        say(r["host_key"], "|", r["name"])
        for k in ("creation_utc", "last_access_utc", "last_update_utc", "expires_utc"): say("  ", k, "|", when(r.get(k)))
        for k in ("path", "is_secure", "is_httponly", "samesite", "is_persistent", "source_scheme", "source_port", "source_type", "has_cross_site_ancestor"): say("  ", k, "|", r.get(k))
        say("   top_frame_site_key |", r.get("top_frame_site_key") or "empty (normal cookie, no page recorded)")
    head("2 All other cookies of the main store that are not from Anthropic (names and times)")
    for r in all_:
        if not common.OWN.search(r["host_key"].lstrip(".")): say(when(r["creation_utc"]), "| last used", when(r["last_access_utc"]), "|", r["host_key"], "|", r["name"])
    head("3 Cookies set within one hour of the cookie, any website")
    for m in mine:
        for r in all_:
            if abs(r["creation_utc"] - m["creation_utc"]) <= 3_600_000_000: say(when(r["creation_utc"]), "|", r["host_key"], "|", r["name"])

def visits():
    head("4 Visit records (DIPS database). A row means the site was opened as a page of its own, or that a redirect passed through it")
    tables = [r["name"] for r in rows("DIPS", "select name from sqlite_master where type='table'")]
    say("tables:", ", ".join(tables))
    for t in tables:
        found = [r for r in rows("DIPS", f'select * from "{t}"') if WORD in str(r).lower()]
        say(t, "| rows for", WORD, "|", len(found))
        for r in found: say("  ", ", ".join(f"{k}={when(v) if isinstance(v, int) and v > 10**16 else hide(str(v))}" for k, v in r.items()))

def cache():
    head("5 Cache entries. The first address in the cache key is the page that asked for the file")
    n, logos = 0, []
    for p in files(DATA):
        if "Cache_Data" not in p.parts or not p.name.endswith("_0") or store(p) != "MAIN APP": continue
        try: d, t = read(p), mtime(p)
        except OSError: continue
        n += 1
        urls = [u.decode("latin1") for u in re.findall(rb"https?://[^\s]+", d[24:24 + int.from_bytes(d[12:16], "little")])]
        if not urls: continue
        host, page = urlsplit(urls[-1]).hostname or "?", urls[0] if len(urls) > 1 else "not recorded"
        if WORD in urls[-1].lower(): say("ADDRESS |", t, "|", shape(urls[-1]), "| asked for by:", shape(page))
        elif WORD.encode() in d.lower(): say("TEXT INSIDE |", t, "|", shape(urls[-1]))
        if not common.OWN.search(host): logos.append((t, shape(urls[-1]), shape(page)))
    say(n, "entries read. Compressed files can hide a text match, so no TEXT INSIDE line is not proof.")
    head("6 Files from other websites in the main cache, and the page that asked for them")
    for t, u, page in sorted(logos): say(t, "|", u, "| asked for by:", page)

def logs():
    head("7 Log lines that name it (IDs, mail addresses and queries hidden)")
    c = 0
    for p in files(HOME / "Library/Logs/Claude"):
        first = None
        for l in read(p).decode("utf8", "replace").splitlines():
            first = first or re.search(r"\d{4}-\d\d-\d\d", l)
            if re.search(re.escape(WORD), l, re.I):
                c += 1
                if c <= 40: say(p.name, "|", hide(l)[:300])
        say(p.name, "| first date:", first[0] if first else "?", "| last change:", mtime(p))
    say("matching lines:", c)

def stores():
    head("8 Other files of the main store that name it (file names only)")
    skip = {"Cache", "Cache.noindex", "Partitions", "vm_bundles", "claude-code", "claude-code-vm", "claude-code-fixed", "Shared Dictionary"}
    n = 0
    for p in files(DATA):
        rel = p.relative_to(DATA)
        if rel.parts[0] in skip: continue
        try:
            if p.stat().st_size > 50_000_000: continue
            k = read(p).lower().count(WORD.encode())
            if k: n += 1; say(k, "|", rel.parts[0] if len(rel.parts) < 3 else "/".join(rel.parts[:2]) + "/...", "|", mtime(p))
        except OSError: continue
    if not n: say("none found")
    say("Local Storage and IndexedDB files are partly compressed, so none is not proof.")

def extensions():
    head("9 Extensions installed in the app, with dates")
    def walk(v, path=""):
        if isinstance(v, dict):
            for k, x in v.items(): walk(x, f"{path}/{k}")
        elif isinstance(v, (str, int)) and re.search(r"(?:/id|name|version|date|time|installed\w*|At)$", path): say(hide(path)[-90:], "|", hide(str(v))[:100])
    try: walk(json.loads(read(DATA / "extensions-installations.json")))
    except ValueError: say("file not readable")

def scan(word):
    global WORD; WORD = word.lower()
    say(f"Claude {common.version()} | word: {WORD} | run {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} UTC")
    for part in (cookie, visits, cache, logs, stores, extensions):
        try: part()
        except Exception as e: say(f"THIS PART STOPPED EARLY ({part.__name__}):", type(e).__name__, e); print("Problem in", part.__name__, e, file=sys.stderr)
