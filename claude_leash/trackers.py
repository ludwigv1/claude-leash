"""Looks up server names in two public tracker lists, EasyPrivacy and Disconnect.
The lists are downloaded and searched on this Mac. Your server names are not sent to the list makers."""
import json, os, re, subprocess, time
from .common import OUT
FOLDER = OUT / "tracker-lists"
MAX_AGE = 4 * 24 * 3600   # EasyPrivacy asks for an update every 4 days
RETRY = 6 * 3600          # wait this long after a failed download
LEAST = 1000              # a real list is much longer. Less means an error page or a changed format
NAME = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+")

def easyprivacy(text):
    """Only rules for a whole server, such as ||example.com^. A rule for one path or one website does not make the server a tracker."""
    rules, allowed = {}, set()
    for line in text.splitlines():
        m = re.fullmatch(r"(@@)?\|\|([^/^$*]+)\^(\$third-party)?", line.strip())
        if not m or not NAME.fullmatch(m[2]): continue
        if m[1]: allowed.add(m[2])
        else: rules[m[2]] = "EasyPrivacy"
    return {h: label for h, label in rules.items() if h not in allowed}
def disconnect(text):
    """Skips two groups: Content also holds ordinary servers such as gstatic.com, and ConsentManagers are the cookie banners."""
    found = {}
    for group, companies in json.loads(text)["categories"].items():
        if group in ("Content", "ConsentManagers"): continue
        for company in companies:
            for sites in company.values():
                for servers in sites.values():
                    if not isinstance(servers, list): continue   # some companies have extra notes here
                    for h in servers:
                        if NAME.fullmatch(h): found[h] = f"Disconnect: {group}"   # a server can be in several groups: the last one wins, because the first two are only about mail
    return found
LISTS = {
    "EasyPrivacy": ("https://easylist.to/easylist/easyprivacy.txt", easyprivacy),
    "Disconnect": ("https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json", disconnect),
}

def parse(name, path):
    """Server names in a downloaded file. Empty if the file is missing, damaged or too short."""
    try: found = LISTS[name][1](path.read_text("utf-8", "replace"))
    except Exception: return {}
    return found if len(found) >= LEAST else {}
def age(path):
    try: return time.time() - path.stat().st_mtime
    except OSError: return float("inf")
def download(url, path):
    """macOS always has curl, and it uses the certificates of the Mac. Some Python versions come without any."""
    try: return subprocess.run(["/usr/bin/curl", "-q", "-fsS", "--proto", "=https", "--max-time", "60", "--max-filesize", "20000000", "-o", str(path), url],
                               capture_output=True, timeout=90).returncode == 0
    except (OSError, subprocess.TimeoutExpired): return False
def refresh():
    """Download the lists that are missing or old. A bad download never replaces a good copy."""
    for name, (url, _) in LISTS.items():
        path, tried, new = FOLDER / name, FOLDER / f"{name}.tried", FOLDER / f"{name}.new"
        if age(path) < MAX_AGE or age(tried) < RETRY: continue
        try:
            FOLDER.mkdir(parents=True, exist_ok=True); tried.touch()
            if download(url, new) and parse(name, new): os.replace(new, path); tried.unlink()
            else: new.unlink(missing_ok=True)
        except OSError: pass   # the watch must go on without the lists
def load():
    """The usable lists: {"EasyPrivacy": {server name: label}, ...}. A missing list is left out."""
    return {name: found for name in LISTS for found in [parse(name, FOLDER / name)] if found}
def match(host, lists):
    """Labels of the lists that name this server or a domain above it, or an empty text."""
    parts = host.lower().rstrip(".").split(".")
    above = [".".join(parts[i:]) for i in range(len(parts) - 1)]
    return ", ".join(label for found in lists.values() for label in [next((found[h] for h in above if h in found), "")] if label)
def dates():
    return ", ".join(f"{name} " + (time.strftime("%Y-%m-%d", time.localtime((FOLDER / name).stat().st_mtime)) if (FOLDER / name).exists() else "not downloaded") for name in LISTS)
