"""Small helpers that the other files share. They only read, and they send nothing."""
import os, plistlib, re, subprocess
from pathlib import Path
from urllib.parse import urlsplit
HOME = Path.home()
DATA = HOME / "Library/Application Support/Claude"
APPS = (Path("/Applications/Claude.app"), HOME / "Applications/Claude.app")
APP = next((p for p in APPS if p.exists()), APPS[0])
SETTING = HOME / ".config/claude-leash/reports-folder"   # optional file with one line: the folder where you want your reports
def reports_folder():
    """The folder you chose in the setting file, or ~/claude-leash-reports. It is outside the code folder, so you don't publish your reports by accident."""
    try: other = SETTING.read_text().strip()
    except OSError: other = ""
    return HOME / (Path(other).expanduser() if other else "claude-leash-reports")
REPORTS = reports_folder()
OUT = REPORTS / "results"
OWN = re.compile(r"(^|\.)(anthropic\.com|claude\.ai|claude\.com|claudeusercontent\.com)$")
SIFT = re.compile(r"siftscience|sift\.com|hexagon-cdn", re.I)
SIFT_CERT = re.compile(rb"[\x0c\x13].Sift Science")   # how the company name looks inside a certificate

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
def address(start):
    """The web address in a cache file. It is near the start of the file: byte 12 says how long it is, and it begins at byte 24."""
    urls = re.findall(rb"https?://[^\s]+", start[24:24 + int.from_bytes(start[12:16], "little")])
    url = urls[-1].decode("latin1") if urls else ""
    try: urlsplit(url)
    except ValueError: return ""   # a damaged address must not stop the whole check
    return url
def cached_names():
    """All server names that the tool can read in the cache now, old and new. It reads only the start of each file, because the whole cache can be large."""
    found = set()
    for p in files(DATA):
        if "Cache_Data" in p.parts and p.name.endswith("_0"):
            try:
                with p.open("rb") as f: url = address(f.read(65536))
            except OSError: continue
            h = urlsplit(url).hostname if url else None
            if h and (store(p) == "MAIN APP" or OWN.search(h)): found.add(h)
    return found
def cache(newer=0):
    """Go through the app's cache: the storage area, the address and the raw bytes of each saved response."""
    for p in files(DATA):
        if "Cache_Data" in p.parts and p.name.endswith("_0"):
            try:
                if p.stat().st_mtime < newer: continue
            except OSError: continue
            d = read(p)
            url = address(d)
            if url: yield store(p), url, d
def shape(url):
    """Shorten an address to server and path. IDs are hidden and everything after the '?' is left out."""
    u = urlsplit(url)
    seg = ["<id>" if len(s) > 24 or re.search(r"\d{3}", s) else s for s in u.path.split("/")][:7]
    return (u.hostname or "?") + "/".join(seg)
def code_hosts():
    """All server names written in the app's files, and which files they are in."""
    found = {}
    for p in files(APP):
        for h in set(re.findall(rb"(?:https?|wss?)://([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)", read(p))):
            found.setdefault(h.decode().lower(), set()).add(p.name)
    return found
