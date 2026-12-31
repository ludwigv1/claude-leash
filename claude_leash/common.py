"""Shared read-only helpers. Nothing here changes the Claude app or sends data."""
import os, plistlib, re, subprocess
from pathlib import Path
from urllib.parse import urlsplit
HOME = Path.home()
DATA = HOME / "Library/Application Support/Claude"
APPS = (Path("/Applications/Claude.app"), HOME / "Applications/Claude.app")
APP = next((p for p in APPS if p.exists()), APPS[0])
SETTING = HOME / ".config/claude-leash/reports-folder"   # optional: one line with another folder for the reports
def reports_folder():
    """The folder from the setting file, or the default. Reports stay away from the code."""
    try: other = SETTING.read_text().strip()
    except OSError: other = ""
    return HOME / (Path(other).expanduser() if other else "claude-leash-reports")
REPORTS = reports_folder()
OUT = REPORTS / "results"
OWN = re.compile(r"(^|\.)(anthropic\.com|claude\.ai|claude\.com|claudeusercontent\.com)$")
SIFT = re.compile(r"siftscience|sift\.com|hexagon-cdn", re.I)
SIFT_CERT = re.compile(rb"[\x0c\x13].Sift Science")   # company name inside a TLS certificate

def files(root):
    for d, _, names in os.walk(root):
        for n in names:
            p = Path(d) / n
            if not p.is_symlink(): yield p
def read(p):
    try: return p.read_bytes()
    except OSError: return b""
def run(*a):
    try: return subprocess.run(a, capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired): return ""
def version():
    try: return plistlib.loads(read(APP / "Contents/Info.plist"))["CFBundleShortVersionString"]
    except Exception: return "unknown"
def store(p):
    r = p.relative_to(DATA).parts
    return r[1] if r[0] == "Partitions" else "MAIN APP"
def cache(newer=0):
    """Yield (store, url, raw bytes) for each cached response."""
    for p in files(DATA):
        if "Cache_Data" in p.parts and p.name.endswith("_0"):
            try:
                if p.stat().st_mtime < newer: continue
            except OSError: continue
            d = read(p)
            urls = re.findall(rb"https?://[^\s]+", d[24:24 + int.from_bytes(d[12:16], "little")])
            if urls: yield store(p), urls[-1].decode("latin1"), d
def shape(url):
    """Host and path with IDs hidden and the query removed."""
    u = urlsplit(url)
    seg = ["<id>" if len(s) > 24 or re.search(r"\d{3}", s) else s for s in u.path.split("/")][:7]
    return (u.hostname or "?") + "/".join(seg)
def code_hosts():
    """Map each server name written in the app's files to the files that name it."""
    found = {}
    for p in files(APP):
        for h in set(re.findall(rb"(?:https?|wss?)://([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)", read(p))):
            found.setdefault(h.decode().lower(), set()).add(p.name)
    return found
