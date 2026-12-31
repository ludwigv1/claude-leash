"""Checks if a server is a known tracker, with two public lists: EasyPrivacy and Disconnect.
It downloads the lists and searches them on your Mac, so the list makers never see which servers you looked up."""
import json, os, re, subprocess, time
from .common import OUT
FOLDER = OUT / "tracker-lists"
MAX_AGE = 4 * 24 * 3600   # EasyPrivacy says to update every 4 days
RETRY = 6 * 3600          # after a failed download, wait 6 hours
LEAST = 1000              # the real lists have thousands of names. With fewer, something went wrong
NAME = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+")

def easyprivacy(text):
    """Only use rules for a whole server, such as ||example.com^. One tracking pixel on a shop's server doesn't make the shop a tracker."""
    rules, allowed = {}, set()
    for line in text.splitlines():
        m = re.fullmatch(r"(@@)?\|\|([^/^$*]+)\^(\$third-party)?", line.strip())
        if not m or not NAME.fullmatch(m[2]): continue
        if m[1]: allowed.add(m[2])
        else: rules[m[2]] = "EasyPrivacy"
    return {h: label for h, label in rules.items() if h not in allowed}
def disconnect(text):
    """Leave out two groups: Content, which has ordinary servers such as gstatic.com in it, and ConsentManagers, the cookie banners."""
    found = {}
    for group, companies in json.loads(text)["categories"].items():
        if group in ("Content", "ConsentManagers"): continue
        for company in companies:
            for sites in company.values():
                for servers in sites.values():
                    if not isinstance(servers, list): continue   # some entries are notes, not servers
                    for h in servers:
                        if NAME.fullmatch(h): found[h] = f"Disconnect: {group}"   # if a server is in several groups, keep the last one. The first groups are only about mail
    return found
LISTS = {
    "EasyPrivacy": ("https://easylist.to/easylist/easyprivacy.txt", easyprivacy),
    "Disconnect": ("https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json", disconnect),
}

def parse(name, path):
    """The trackers in a downloaded list. Empty if the file is missing or broken."""
    try: found = LISTS[name][1](path.read_text("utf-8", "replace"))
    except Exception: return {}
    return found if len(found) >= LEAST else {}
def age(path):
    try: return time.time() - path.stat().st_mtime
    except OSError: return float("inf")
def download(url, path):
    """Uses curl because every Mac has it. Python's own download can fail when Python was installed without certificates."""
    try: return subprocess.run(["/usr/bin/curl", "-q", "-fsS", "--proto", "=https", "--max-time", "60", "--max-filesize", "20000000", "-o", str(path), url],
                               capture_output=True, timeout=90).returncode == 0
    except (OSError, subprocess.TimeoutExpired): return False
def refresh():
    """Download a list if it is missing or old. If the download is broken, the old copy stays."""
    for name, (url, _) in LISTS.items():
        path, tried, new = FOLDER / name, FOLDER / f"{name}.tried", FOLDER / f"{name}.new"
        if age(path) < MAX_AGE or age(tried) < RETRY: continue
        try:
            FOLDER.mkdir(parents=True, exist_ok=True); tried.touch()
            if download(url, new) and parse(name, new): os.replace(new, path); tried.unlink()
            else: new.unlink(missing_ok=True)
        except OSError: pass   # the rest of the watch works without the lists
def load():
    """The lists that are ready to use, each with its servers and the label for the warning."""
    return {name: found for name in LISTS for found in [parse(name, FOLDER / name)] if found}
def match(host, lists):
    """Which lists have this server? For a.b.example it also looks for b.example. Empty if none has it."""
    parts = host.lower().rstrip(".").split(".")
    above = [".".join(parts[i:]) for i in range(len(parts) - 1)]
    return ", ".join(label for found in lists.values() for label in [next((found[h] for h in above if h in found), "")] if label)
def dates():
    return ", ".join(f"{name} " + (time.strftime("%Y-%m-%d", time.localtime((FOLDER / name).stat().st_mtime)) if (FOLDER / name).exists() else "not downloaded") for name in LISTS)
